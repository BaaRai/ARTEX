# Account Security Setup & Checkup — Passwords, MFA / 2FA, Recovery & Breach Workflow (SOP)

## Purpose
A **guidance-only** workflow to help the user lock down an online account (email, bank, social,
work) — strong unique passwords, MFA/2FA, recovery options, and checking breach exposure. The AI
*coaches and checks*; it never signs in as the user or handles their secrets.

## When to use
The user asks to "secure my account(s)", "set up 2FA / MFA", "sort out my passwords", "am I in a
data breach?", or to run the account-security workflow.

## Hard safety rules (never break)
- **The AI never types, stores, reads back, or asks for the user's passwords, OTP/2FA codes, or
  recovery codes.** Every sign-in and every secret stays with the user (or their password manager).
- The AI does not log into the account, change the account's settings itself, or approve a security
  prompt for the user. It guides; the user performs each step.
- Never advise turning a security control *off*, reusing a password, or sharing codes with anyone.

## Step-by-Step Procedure
1. **Prioritise** — start with the highest-value accounts: primary email first (it resets the
   others), then banking/payment, then work, then the rest.
2. **Unique strong passwords** — recommend a password manager (e.g. KeePassXC, shipped) and a long
   unique passphrase per account. Offer to open the password manager so the user can create/store
   it themselves; the AI never sees the value.
3. **Turn on MFA / 2FA** — walk the user to the account's security page and have *them* enable 2FA,
   preferring an authenticator app or hardware key over SMS. Explain why app/key beats SMS.
4. **Save recovery options** — have the user record backup/recovery codes somewhere safe (printed or
   in the password manager) and set a recovery email/phone they control. The AI does not read the
   codes.
5. **Review access** — prompt the user to check active sessions / connected apps / app passwords on
   the account and revoke anything unfamiliar.
6. **Breach exposure** — explain the user can check whether their email/password appeared in a known
   breach (e.g. a reputable "have I been pwned" style service) and, if so, change that password
   everywhere it was reused and enable MFA. The AI does not submit the user's data to any service on
   their behalf.
7. **Plain-words summary** — list what is now protected and the next most important account to do,
   as a short checklist the user can continue on their own.

## Boundaries
- Guidance and checklist only: no credential entry, no logging in, no changing or disabling account
  settings by the AI, and no sending data to third parties for the user. Entering passwords, codes
  and recovery details is always the user's own action (or their password manager's).
