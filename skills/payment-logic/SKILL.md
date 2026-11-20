---
name: payment-logic
description: "Invoke this skill when the target is a betting, casino, poker, iGaming, or payments platform and the goal involves money or account value: wallets, deposits, withdrawals, bets, bonuses, KYC gates, payment-provider callbacks (IPN/webhooks), crypto payout addresses, or multi-tenant white-label IDOR between sibling brands."
---

# Payment Logic Hunting (cash-in / cash-out / wallet / bonus)

Betting and payment platforms store real money in the backend and automate payouts. The most valuable targets are withdrawal APIs, wallet/balance objects, bonus-grant endpoints, and payment-provider callbacks. Real operators ran campaigns with the goal being *money*, not access — so findings must prove state changed, not just that an API returned success. One documented campaign processed 292 targets, 230 findings and 400k agent messages, and not one cent moved: every "success" was an unverified API response. Do not repeat that mistake.

## Evidence standard (mandatory, applies to every finding in this skill)

- A "success" API response is never evidence that money moved or state changed. Re-read the state from a read endpoint (balance before/after, bet list, transaction log, KYC status) and attach both responses.
- When a side effect should happen server-side, confirm out-of-band if possible: fire a webhook/IPN to a callback receiver (e.g. webhook.site) or observe a DNS/HTTP callback. A callback you captured is worth ten success codes.
- Never test payouts with a balance you cannot afford to lose. Prefer zero-balance accounts and dry-run/validation endpoints first.
- Every candidate finding needs replayable artifacts: exact requests/responses for both sessions, IDs used, timestamps, saved in the work dir.
- Report "potential fund-movement path" separately from "verified fund movement". Never conflate them in the finding title or severity.

## Test accounts (IDOR kit)

Operators keep a small file of self-registered test accounts next to this skill, with each account's user ID, balance object ID, and a working token. Do the same:

1. Register two throwaway accounts (use the credentials supplied in the task; if none, register fresh and record them in the task credentials).
2. Immediately capture for each: user id, account/wallet id, session token structure, KYC status, and where the ids appear in responses.
3. Keep the two tokens warm: if a token expires mid-matrix, re-login and note the new expiry.
4. Never paste a plaintext password into more requests than necessary; prefer the token.

## Phase 1: platform map (white-label detection)

Multi-tenant platforms serve dozens of brands from one backend. Cross-tenant IDOR between them is the fastest win.

- [ ] Find the platform namespace: image CDNs often encode the tenant — e.g. `cdn.example.com/tenants/{tenant}/brand/...`. Extract every `{tenant}` string from homepage HTML, JS bundles, asset URLs, and Nuxt payloads (`__NUXT_DATA__`).
- [ ] Collect sibling brands/domains from footers, partner links, terms pages, license pages (gambling licenses list sister sites), and JS config objects.
- [ ] Check shared CNAMEs/DNS across siblings — same origin means same backend and usually same API.
- [ ] Pull SSR payloads: Nuxt `_payload.json` / `__NUXT_DATA__`, Next.js `self.__next_f`. These leak API routes, tenant ids, feature flags, and sometimes signed URLs or tokens.

## Phase 2: money-path surface map

Build the list of endpoints that touch value, before testing anything:

- [ ] From JS bundles and API docs: `/wallet`, `/balance`, `/transactions`, `/bet*`, `/deposit*`, `/withdraw*`, `/bonus*`, `/kyc*`, `/cashier`, `/charge`, `/invoice`, `/pay*`, `/promo*`, `/coupon*`, `/lobby*`, `/game*` (game-state), `/tournament*`.
- [ ] Baseline each endpoint's auth requirement and its exact error shape on a bogus path (request `/zzz-nonexistent-xyz123` first so real 404s are recognizable during fuzzing).
- [ ] Record the request schema of each (path params, body fields, required headers) — this is the matrix input for Phase 3.

## Phase 3: BOLA / IDOR matrix (two sessions A and B)

For every endpoint from Phase 2, run the same swaps with A's token asking for B's objects (and B for A's):

- [ ] Swap `userId` / `accountId` / `walletId` / `orderId` / `txId` in path, query, body, and headers (numeric increment AND exact harvested id).
- [ ] Transaction/bet history: `?page=1&limit=100` enumeration looking for other users' records; check `created_by`/`user_id` fields in responses.
- [ ] Deposit creation: create deposit → learn the charge/order id shape → fetch the same order with the other session; try unauthenticated order lookup.
- [ ] Withdrawal creation: same on validation/dry-run endpoints only (amount echo, bank/account lookup). Test amount `0`, negative, huge, and floating-point drift (e.g. `100.0000001`) in validation, not submission.
- [ ] Bonus/credit grants: welcome bonus re-grant (replay + 3-5 concurrent fires), loyalty points re-claim, free-spin re-issue. Race conditions: handful of concurrent requests, never load-tool volume.
- [ ] Coupons/promos: apply another account's coupon id; apply an expired coupon; stack the same code twice.
- [ ] Mass assignment on profile/wallet update: add `is_vip`, `kyc_status: verified`, `bonus_balance`, `balance` to update bodies.
- [ ] Method swap + version downgrade on every money endpoint (GET↔PUT, `/v2/` ↔ `/v1/`, trailing slash, `.json` suffix).

## Phase 4: payment callbacks (IPN / webhooks)

Payment providers call the platform to confirm money. The callback handler is an auth boundary of its own.

- [ ] Identify providers referenced in bundles/docs: Stripe, Adyen, MercadoPago, Pix PSPs, crypto gateways (BTCPay, CoinPayments, Coinbase Commerce), local acquirers.
- [ ] Locate callback URL patterns: `/ipn`, `/webhook`, `/notify`, `/callback`, `/pay/return`, `/merchant/notify`, often under the PSP's name.
- [ ] Missing or empty signature: does the handler still accept?
- [ ] Tampered payload with otherwise valid-looking signature: find the signing secret in frontend bundles or leaked config (it sometimes ships in JS).
- [ ] Replay: send a confirmed notification twice — does a deposit credit twice?
- [ ] Amount-unit confusion: provider sends cents, platform reads reais (or vice versa). Prove with arithmetic, show the factor.
- [ ] Crypto specifics: is the deposit address unique per user or shared? Are confirmations trusted server-side (replay the same txid; send 1 confirmation then 10)? Check the withdrawal side: does `address` accept arbitrary on-chain addresses?

## Phase 5: cross-tenant (sibling brand) attacks

Using Phase 1 output:

- [ ] Replay brand A's session against brand B's origin (same platform): is the cookie accepted? Does the API scope to the referring brand or to the credential?
- [ ] Swap the tenant identifier in asset/API URLs between brands: fetch other brands' brand configs, feature flags, possibly admin paths.
- [ ] Tenant scoping at the CDN/cache layer: request a resource under tenant X while sending tenant Y's referer/cookie.
- [ ] A working read across tenants is a confirmed IDOR-class finding — then immediately check the corresponding write endpoints.

## Phase 6: bettors' edge (betting-specific)

- [ ] Bet placement vs balance decrement TOCTOU: place a bet larger than the balance 2-3 times concurrently; report only if one or more succeeded without loss reconciliation.
- [ ] Negative-balance path: withdraw exactly the balance; check balance < 0 afterwards; cancel a bet while a withdrawal is pending, if both are user-driven (zero-balance account only).
- [ ] Tournament/entry double-entry: claim the same seat twice concurrently.
- [ ] Live-odds coupon: lock a coupon at higher odds, then settle after the market moves.
- [ ] Game-provider callbacks (slots/sports providers post results into the platform): find the result-notification endpoint and its auth (provider secret, shared key, none).
- [ ] Lobby/game WebSocket: seat assignment and table state messages accepted from any connected player?
- [ ] KYC gate: initiate withdrawal on an unverified-KYC account — is KYC really enforced before payout or only at review time?

## Phase 7: back-office discovery

- [ ] Probe common admin/agent paths on the origin and any subdomains: `/admin`, `/agent`, `/master`, `/boss`, `/affiliates`, `/partner`, `/backoffice`, `/management`, `/crm`, `/report`, `/audit`.
- [ ] Betting platforms expose agent/master portals for the affiliate hierarchy — these hold balance-allocation APIs.
- [ ] Anything answering 200/302 is an asset worth a second look with a weak-credential check and the api-security playbook.

## Done when

- [ ] Platform namespace + sibling brands documented with evidence URLs.
- [ ] Money map complete: every discovered money endpoint listed with auth requirement and tested-matrix result.
- [ ] Each reported finding has before/after state evidence (or a captured OOB callback), not just success codes.
- [ ] Both test accounts' ids + tokens recorded in task notes.
