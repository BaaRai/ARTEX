---
name: tg-miniapp
description: "Invoke this skill when the target offers Telegram login, a Telegram mini app, a Telegram bot integration, or accepts Telegram as a social identity — common on betting, casino, and crypto platforms. Covers initData signature checks, bot-token leaks, webhook probing, and login-with-Telegram bypass."
---

# Telegram Mini App & Login Testing

Telegram is a favorite fast-login for betting/casino apps, and the auth handshake is a simple HMAC that teams frequently skip verifying. If Telegram is part of the sign-in story, assume the bug budget lives in `initData` handling until proven otherwise.

## 1. Find the surface

- [ ] Look for the Telegram Login widget (blue button), `window.Telegram.WebApp`, bot links (`t.me/BotName`), and mini-app links (`t.me/BotName/app`) in the homepage and JS bundles.
- [ ] Extract the bot username and any `bot_token` references in bundles, config endpoints, or error messages.
- [ ] Note which backend endpoint receives Telegram data (often `/auth/telegram`, `/api/auth/tg`, or a generic social-callback route).

## 2. initData verification (the core test)

Telegram mini apps send `initData` — a URL-encoded string of `user=<base64url JSON>&auth_date=<unix>&hash=<hmac>` where `hash = HMAC-SHA256(data_check_string, key)` and `key = HMAC-SHA256(bot_token, "WebAppData")`.

Server-side correctness requires: recompute the hash, verify the user JSON, and check `auth_date` freshness (typically reject > a few hours old).

- [ ] Capture a real `initData` from the login flow (browser devtools / Playwright network tab).
- [ ] Tamper test matrix, one field at a time, keeping everything else valid:
  - `user.id` → your own id or an adjacent id (does the server trust `user.id` over the hash?).
  - `user.is_premium` / `user.username` → cosmetic fields that sometimes gate features.
  - `auth_date` → set 30 days in the past (expired-date acceptance = stale-session replay).
  - Remove `hash` entirely (empty-hash acceptance is the #1 bug class here).
  - Swap in another Telegram user's valid `user` blob with your hash structure if you have a second Telegram account.
- [ ] Encoding tricks: duplicate the same key twice (`user=A&user=B`) — many parsers take the first or last differently.
- [ ] If the site also exposes a bot token (bundles, `/config`, crash reports): compute the `WebAppData` key yourself and *forge valid initData for any user id*. A self-forged, correctly-signed payload accepted by the server is a confirmed critical auth bypass.

## 3. Bot API probing

With a discovered bot username/token:

- [ ] `https://api.telegram.org/bot<token>/getMe` — token validity + bot info.
- [ ] `getWebhookInfo` — reveals the webhook URL (internal host?), `pending_update_count`, and whether drop_pending_updates is off.
- [ ] A webhook pointing at an internal host or an unauthenticated update-receiver is an SSRF/injection angle: send a crafted update (message with your own text/entities) and see what the target stores or renders (stored XSS in the admin console is common).
- [ ] Enumerate chats the bot serves if the endpoint exposes chat ids (deep links `/start <promo>` often carry user ids).

## 4. Betting-platform specifics

- [ ] Promo/invite codes arrive through Telegram (`/start REF123`): test code reuse across accounts and cross-brand code acceptance (white-label networks share one bot or not).
- [ ] Deposit/withdrawal proof-of-payment is often submitted as a Telegram message to a support bot: find the upload/message endpoint, test other users' proof ids, and whether proof acceptance is idempotent.
- [ ] VIP chat / customer-service bot tokens sometimes ship in the bundle with scopes to read chat history.

## Evidence standard

Save the exact `initData` string(s): the real one, each tampered variant, and the server's response to each. A forged-token finding needs the forge computation shown (data_check_string + key derivation) so it replays byte-identical on retest.

## Completion self-check

- [ ] Bot username, callback endpoint, and (if found) token recorded with source URLs.
- [ ] At least the empty-hash and stale-auth_date variants tested with saved responses.
- [ ] Any accepted forgery demonstrated end-to-end: forged initData → session created → profile of the chosen user id rendered.
