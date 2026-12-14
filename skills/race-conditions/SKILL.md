---
name: race-conditions
description: Invoke this skill when a target has an operation that should be limited to a single use or a fixed quantity (coupon redemption, balance transfer, inventory decrement, single-use token, rate-limited action) — single-packet/concurrent-request race-condition testing (TOCTOU) to bypass the limit.
trigger: race condition, toctou, single packet attack, turbo intruder, concurrent request, double spend, coupon reuse, limit bypass, inventory race, time of check time of use
---

# Race Conditions (TOCTOU)

A race condition exists when an application checks a constraint (balance, stock, one-time
flag) and acts on it in two separate steps without atomicity — sending many requests at
once can land multiple requests inside that window before any of them commits the state
change the check was supposed to prevent.

## Boundaries

- **No destructive testing.** Only run race-condition tests against the engagement's own
  test accounts/resources and only against actions whose effect is reversible or trivially
  cleaned up after (a test coupon, test inventory item, test account balance) — never
  against real user accounts, real inventory, real payment processing, or any action whose
  side effect cannot be undone.
- Race-condition tests use a handful of concurrent requests (same bound `api-security`
  states for rate-limit testing), never a load-testing tool or a volume high enough to
  degrade the service for other users — the technique needs tight request timing, not
  request volume; 20–50 near-simultaneous requests is normally enough to detect a race,
  not thousands.
- Do not chain a confirmed race into repeated real-world abuse (e.g., don't actually drain
  a test balance to zero and keep going "to see how far it goes") — demonstrate the
  primitive once with the minimum requests needed to prove the limit was bypassed, then
  stop and record the before/after state.

## Phase 1: Identify candidate endpoints

Look for any operation with an implied single-use or quantity constraint:

- Coupon/promo-code redemption (should apply once per user/code).
- Balance/wallet operations: withdrawal, transfer, refund, gift-card redemption.
- Inventory/stock decrement on a limited-quantity item.
- Single-use tokens: password-reset, email-verification, invite codes, 2FA backup codes.
- Vote/like/rating actions meant to be limited to one per user.
- Account actions gated by a counter (free-trial activation, referral-bonus claim).

## Phase 2: Confirm the window exists

- Send the same request twice sequentially first — if the second attempt is rejected with
  an "already used"/"insufficient balance" error, a check exists; the question is whether
  it is atomic with the action.
- Identify what session/auth context the request needs (cookie, bearer token, CSRF token)
  since all concurrent copies must carry valid, matching credentials.

## Phase 3: Fire the race

- **Single-packet technique (preferred when available):** craft all N requests on a single
  TCP connection using HTTP/2 multiplexing or the "last-byte-sync" trick (send all request
  headers/body except the final byte, then release the final bytes together) to minimize
  jitter — this is the core idea behind Burp's Turbo Intruder single-packet attack and
  gives the most reliable results.
- **Simple concurrent-request fallback:** fire 20–50 identical requests in parallel from a
  short script (`asyncio`/`httpx`, or parallel `curl`) if single-packet tooling isn't
  available — less reliable against fast backends but still finds many real-world races.
- Repeat a few times with slightly different batch sizes/timing if the first attempt
  doesn't show a double-processed result — network jitter means a single attempt is not
  conclusive evidence of *absence* of a race.

## Phase 4: Confirm the result

- Compare the before-state and after-state of the constrained resource (balance, stock
  count, redemption-count field) against what a correctly-synchronized implementation
  would produce for N requests, not just whether multiple HTTP 200s came back — the
  responses, not just the requests, are what might show the double-processing, but the
  authoritative proof is the backend state.
- A race is confirmed when the resource was decremented/credited/redeemed more times than
  the single-use/quantity constraint should allow for N concurrent requests.

## Verification

Record: the endpoint and request template, the exact concurrency technique and batch size
used, the before-state and after-state of the constrained resource, and — where visible —
which of the N responses indicate the request was accepted versus rejected. A finding
needs the state discrepancy, not just overlapping response timestamps.
