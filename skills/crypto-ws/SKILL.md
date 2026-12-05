---
name: crypto-ws
description: Invoke this skill when the target exposes WebSockets, signed-transaction flows, order books or other real-time money surfaces.
---

# Crypto WS (WebSockets, tx signing and money-surface testing)

Under an **authorized** engagement covering exchanges, wallets, miners dashboards
or casino ledgers, realtime surfaces hide classes that plain request/response
testing never reaches: frames outlive HTTP, signatures get replayed across
environments, and balances move without a page load. Work the phases below in
order and bind every finding to its frame pair (evidence discipline, P43).

## 1. Handshake & auth

- Capture the upgrade pair: request (`Sec-WebSocket-Key`, `Sec-WebSocket-Version: 13`,
  `Connection: Upgrade`) and response (`101 Switching Protocols`, echoed key hash).
  No handshake frames, no finding — attach both.
- Where does auth live? Compare the three common carriers: **cookie** (session must
  already exist — unauthenticated upgrade usually succeeds and fails later),
  **subprotocol** (`Sec-WebSocket-Protocol: <token>` slots), **query param**
  (`?token=` — leaks into access logs and Referer).
- HTTP vs WS authorization can diverge: the upgrade passes but frames do not
  (server checks auth per message), or vice-versa (upgrade 401 while the same
  cookie works over REST). Test both directions.
- Reconnect re-auth: drop the socket, reconnect with a rotated/expired token and
  with a different account — stale session state surviving reconnect is a finding.

## 2. Message protocol

- Fuzz the envelope: unknown `type` values, missing fields, extra fields, wrong
  nesting (object where string expected, string where number expected — polymorphic
  fields like `"100"` vs `100`).
- Sequence/idempotency: replay the same `id`/`client_order_id` twice; fire two
  messages with the same idempotency key from two connections; observe dedup vs
  double-processing.
- Nonce replay across sessions/reconnects: a nonce accepted once must not be
  accepted again after reconnect within the same key.
- Size limits: send an oversized payload (1 MiB+) and watch for silent truncation,
  connection drops without close codes, or buffering blowups.
- Replay-driven proof (E5 tooling): locate the record with `traffic_search`, read
  its frames with `traffic_messages` (the `seq` numbers live there), then tamper
  with `traffic_stream_replay`. c2s frames are the re-send source; SSE records
  reconnect through `last_event_id`. Double-spend example — send the
  `client_order_id` frame twice and watch the target count every arrival:

      {"id":"<exchange-id>","edits":[{"seq":<frame-seq>,"action":"duplicate","times":1}]}

  Every reply carries per-frame hash+preview pairs: that is the P43 receipt.

## 3. Tx signing & replay

- Signature malleability: low-s vs high-s `s` values (EVM chains), duplicate or
  zero `v` forms — does the server accept both encodings of the same signature?
- Chain-id / network-id swaps: a staging signature accepted against prod (or a
  mainnet tx replayed on testnet) means the domain separator is missing or fixed.
- Nonce reuse/order: submit nonces out of order, reuse one, skip one — account for
  EIP-1559-style gas fields being part of what is (not) signed.
- Valid-staging-accepted-in-prod: replay the exact signed message across
  environments; anything but rejection is worth a finding.

## 4. Balance, orders, ticks (IDOR surface)

- Ownership substitution: endpoints that REST-expose what WS events announce —
  fetch another user's order/balance by sequential id through the HTTP sibling.
- Sequential ids everywhere: `orderId=123456` next door is often `123457` someone
  else's. Check authorization on every id-shaped parameter, not just the socket.
- Cross-account subscriptions: subscribe to channel `user:<other>` / `ws://…/orders/BTCUSDT?account=X`
  and see whose data arrives.

## 5. Tick & orderbook surface

- Stale acceptance: feed a tick older than the freshness window; does the book
  apply it anyway? (Late-binding price bugs love stale feeds.)
- Out-of-order acceptance: send t2 before t1 (sequence numbers inverted) — last
  write wins vs sequence guard.
- Trusted price source: which feed prices the position/balance? If an internal
  echo or client-supplied value moves money, that is the finding.
- Spread/limit edge cases: zero-decimal tokens, 8-decimal tokens, dust balances
  rounding at settlement boundaries.

## 6. Noise discipline (money-path targets)

- Money-path alvos → governor mode `balanced`; keep bursts short. This surface
  emits a lot of traffic by nature: prefer targeted subscriptions and
  replay-driven probes over long soak listens unless the goal needs one.
- Rate-limit windows on subscribe/send: hammering usually yields a `429`-style
  close code — record it, back off, resume; the disconnect reason is evidence too.

## 7. Evidence checklist (bind every claim)

- [ ] Handshake request+response pair captured (traffic binding present).
- [ ] Trigger message(s) attached to the finding (frame → outcome pair).
- [ ] Auth carrier named (cookie/subprotocol/query) and divergences tested.
- [ ] For signing findings: chain/network ids, nonce behavior and the exact
      rejected/accepted signature forms recorded.
- [ ] A finding without bound traffic does not close a goal (P43) — wire the
      frames through the capture proxy so the binding exists.