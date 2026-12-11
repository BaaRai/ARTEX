---
name: auth-takeover-playbook
description: "Invoke when testing authentication: password reset, OTP and MFA, session handling, JWT, OAuth and SSO. Aim for a complete takeover chain on an account you control, proved end to end, rather than a theoretical missing control. Covers reset-token weaknesses, OTP brute force and reuse, session fixation and invalidation, JWT algorithm confusion and key handling, OAuth redirect abuse, and how to capture the chain as evidence."
---

# Authentication takeover playbook

Authentication bugs are chains, not single requests. The finding is the last request in
the chain — the one where you are logged in as someone else, or where a control that
should have stopped you did not.

## Ground rules

- Use accounts **you created** for the victim side. Never take over a real user's
  account, even if the flaw allows it — prove it on your own second account.
- `save_task_credential` both accounts so the chain survives across turns.
- Stop at the minimum proof. Reading the victim's profile is enough; do not go further
  into their data than the claim requires.

## Password reset

Test in this order, because the early ones are the most common:

1. **Token in the response or in a referrer.** Does the reset call return the token, a
   masked token, or a link? Check every response field and header.
2. **Token reuse and expiry.** Can the same token be used twice? Does it expire? Does it
   expire after the password changes?
3. **Token binding.** Is the token tied to the user it was issued for, or is it a
   session-level value? Swap the user id or email in the reset request.
4. **Host header poisoning.** Send `X-Forwarded-Host` or a modified `Host`; if the reset
   email link points at your host, the victim's token arrives at you.
5. **User enumeration.** Different responses for known and unknown emails.
6. **Reset by email change.** Change the email on the account, then reset — does the old
   address still receive a valid link?

## OTP and MFA

- **No rate limit, or a limit you can reset** by changing an IP-ish header, a device id,
  or the session.
- **Response manipulation.** If the client decides success from a JSON field, check
  whether the server also decides from it.
- **OTP reuse.** A code that stays valid after a successful use, or across accounts.
- **OTP leak.** Returned in the response, in a header, or logged in an error.
- **Brute force with a small space.** 4 digits with no lockout is a finding; capture the
  successful attempt after a bounded number of tries, not a million requests.
- **MFA disable without re-authentication**, or disable via a session that was never
  MFA-verified.
- **Race.** Two concurrent verifications of the same code, or one code redeemed twice.

## Sessions

- **Fixation.** Set a session cookie you choose before login; if it stays the same after
  authentication, the session is fixable.
- **No invalidation.** Logout, password change, and MFA enable should kill other
  sessions. Prove an old token still works.
- **Cookie flags.** `HttpOnly`, `Secure`, `SameSite` — a hardening gap unless you show
  the theft path; report accordingly.

## JWT

- **`alg: none`** and **algorithm confusion** (RS256 → HS256 using the public key as the
  secret). The proof is a token you forged being accepted.
- **Weak secret.** Crack it offline against the captured token, then forge.
- **`kid` injection** — path traversal or SQL in the key id.
- **`jku`/`x5u`** pointing at a key set you host.
- **Claim trust.** `role`, `tenant`, `email_verified`, `sub` — change one and see if the
  server believes you.

## OAuth and SSO

- **`redirect_uri`** — open redirect, prefix match, path traversal, or a registered
  domain you can control.
- **`state` missing** — CSRF on the callback, linking your identity to a victim's.
- **Code reuse** and **code injection** across clients.

## The proof

Capture the whole chain as a sequence, then bind the last two requests as `proof`: the
one that obtains the privilege and the one that uses it against the victim account. In
the write-up, list the steps in order with the exact requests, and state which control
was missing at which step. A chain described but not captured is a lead.
