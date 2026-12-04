---
name: sso-idp
description: Invoke this skill when the target uses or exposes SSO — login redirects to an external IdP, SAML assertions in requests/responses, paths like /saml, /sso, /oauth, /oidc, /.well-known/openid-configuration, or IdP metadata URLs.
---

# SSO & IdP Testing (SAML / OIDC)

Under an **authorized** engagement, break the identity layer, not just the app behind it. SSO misconfiguration is the highest-paid bug class on bank/gov stacks: one IdP defect often unlocks every tenant and every user of every integrated app.

**Work order:** Recon → enumerate what you can test without credentials → test the protocol defects below (they are mostly credential-free) → only then exercise flows with provided service credentials. Record every claim you make as a finding bound to the captured request/response pair that proves it.

---

## 1. Recon (find the IdP before poking)

Collect first, probe second. Most IdP surfaces announce themselves:

| Where | What to look for |
|---|---|
| Login flow | 302 to `https://<idp>/...`, `?redirect=...` back-channels, hidden `<input name="SAMLResponse">` forms |
| Discovery endpoints | `/saml/metadata`, `/sso/saml/metadata`, `/.well-known/openid-configuration`, `/oauth/authorization-server`, `/connect/.well-known/openid-configuration` (Keycloak), `/.well-known/jwks.json` |
| Paths to try when login is opaque | `/saml2/login`, `/saml/login`, `/sso/login`, `/sso/saml/acs`, `/oauth/authorize`, `/oauth/token`, `/oidc/authorize`, `/idp`, `/adfs/ls/`, `/realms/` (enumerate Keycloak realms via `/.well-known/openid-configuration` error leaks) |
| JS bundles | strings for `client_id`, `redirect_uri`, `authority`, `metadataUrl`, token endpoints (the SPA config usually names the whole OIDC setup) |
| Traffic already captured | any `SAMLResponse` / `RelayState` / `id_token` / `code=` in the MITM log — these are your entry tickets; replay them instead of re-discovering |

Output of recon: **SP metadata URL**, **IdP entity ID**, **ACS endpoint(s)**, **redirect URIs allowlist**, and which protocol is actually in play (SAML, OIDC authorization-code, implicit, both).

## 2. SAML surface (test these even without user credentials)

1. **Metadata trust:** fetch SP metadata; note `validUntil` (missing/far-future = never rotated), signing requirement (`WantAuthnRequestsSigned` vs `WantAssertionsSigned`), and whether signature validation is optional. Optional-signature assertions are an open door.
2. **Assertion replay:** capture any `SAMLResponse` (or get one from a lab session). Replay it: twice (replay protection?), after modifying `NotOnOrAfter` backwards (clock-skew window — try +5 min, +15 min deltas), from a different source IP if the binding allows. HTTP-Redirect binding encodes the assertion base64deflated in the query string: it travels unauthenticated in the URL.
3. **XML Signature Wrapping (XSW):** if the assertion is signed but validation is lax, wrap: extract `<Signature>` + signed element, inject a new unsigned `<AttributeStatement>` (role escalation) around it. Test both "wrap the whole thing" and "attribute insertion" variants. A second valid assertion appended inside the same envelope also counts.
4. **Entity expansion / XXE:** the SP parses XML. Classic payloads (`<!ENTITY xxe SYSTEM "file:///etc/passwd">`, billion-laughs) into the `SAMLResponse` form field; also try `<!DOCTYPE samlp:Response [<!ENTITY % d SYSTEM "http://<your-capture-host>/x">]` for OOB confirmation of server-side fetches.
5. **ACS endpoint flaws:** wrong-content-type acceptance (send `SAMLResponse` as JSON/query param where a form post is expected and vice versa), missing audience/restriction enforcement (assertion for tenant A accepted on tenant B — try captured assertions across subdomains), `RelayState` used as redirect target (open redirect + token smuggling via RelayState).
6. **Attribute over-trust:** once you get any assertion through, check which attributes drive authorization (`groups`, `entitlements`, custom role attrs) — weakly-validated attribute mapping turns an IdP bug into an app privilege escalation.
7. **Certificate issues:** expired/rotated cert still trusted, self-signed accepted where it shouldn't be, RSA-1024, `sha1` digest signatures on a stack that advertises `sha256`.

## 3. OIDC surface

1. **`redirect_uri` open redirect:** compare each accepted `redirect_uri` against the registered allowlist. Probe suffix/character-classic bypasses: trailing slash vs dot, `@host` trick, double-encoding, fragment-only differences. If the check is prefix-only, a registered `https://app.example.com/auth/callback` often accepts `https://app.example.com.attacker/`.
2. **Authorization code flow defects:** code replay (use the same `code` twice at `/token`), code sent in query string on the redirect (readable by referrer logs), PKCE absent or `S256` forced down to `plain`/skipped (if you control the authorize call, omit `code_challenge`).
3. **Nonce:** reuse the same `nonce` across two sessions → if the RP doesn't bind it, replay the second `id_token`. Missing nonce on an implicit flow = full id_token forgery-by-replay.
4. **`aud` confusion:** capture an `id_token`/access token issued to client A; present it on client B's endpoints (same IdP, different app). Also try tokens whose `aud` is an array containing B.
5. **Token leakage:** `id_token` in URL fragment survives, but some SPAs leak it in logs/referrers; check for tokens in query strings on any endpoint, in `Set-Cookie` on non-secure contexts, and in CORS-enabled error pages that echo the auth response.
6. **Discovery leakage:** `/authorize?error=...` responses often echo `redirect_uri`, `client_id`, `response_type` — use malformed values to enumerate other tenants'/apps' registrations.
7. **Back-channel logout / userinfo:** GET-based `/userinfo` is CSRF-friendly; logout endpoints without anti-CSRF tokens let you log out (or, on broken implementations, log **in-as**) arbitrary sessions.

## 4. Service credentials when provided

- SAML: locate the SP's signing/encryption certs (metadata), note their rotation history if visible; a leaked SP private key in any response/footer/debug page signs assertions as anyone.
- OIDC: `client_secret` in a public SPA bundle or a POST body without TLS pinning = mint your own code/token requests directly at the `/token` endpoint (you don't even need a user).
- After authenticating through the IdP: enumerate `GET /me`-style introspection for the full attribute set, then re-test every role-gated route with the minimum-attribute variant.

## 5. Evidence checklist (bind the finding, don't describe it)

Every SSO finding must carry the exact request/response pair that proves it:
1. The crafted input (wrapped XML / forged token / bypassed redirect) in full, with headers.
2. The target's accepting response (status + the body that shows the effect: session cookie set, profile returned, attribute echoed).
3. The delta vs the negative control (same request minus the defect → rejected) — no control, no proof.
4. For replay/XSW: the original assertion, the modified one, and both acceptance proofs side by side.
5. Severity logic to state in the summary: *which principal* you reached and *what it can do* (tenant list, role level, data scope).
