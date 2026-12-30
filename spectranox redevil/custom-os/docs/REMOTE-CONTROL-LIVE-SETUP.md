# Remote control: live-setup plan (24 December 2026)

Goal: take remote control from "built + tested with stubs" to working for a real user — talk to your laptop's
Spectranox AI from the website, with your conversations in your own Firebase account. Contract:
`live-build/security/REMOTE-CONTROL.md`. Code map + status: [[spectranox-remote-control]]. Author: Manoj Koravangi.

Who does each step: **(owner)** only you can, **(website)** the Spectranox website session, **(me)** this/OS side,
**(auto)** already wired. Nothing is baked until you say version one is done ([[spectranox-no-iso-until-owner-says]]).

## Phase 0 — prerequisites (blockers; feature cannot work live until all are in place)

1. **(owner) Firebase web key.** Put the `spectranox-os` web config at
   `C:\SpectranoxOS-Build\keys\firebase-web.json` = `{"apiKey":"..."}` (plus authDomain/databaseURL as the page
   needs). It stays on the server, never in the image. The service-account key is already there.
2. **(owner) Where the laptop gets its token, and the matching-id decision — THE key architecture choice.**
   For a laptop and the website to share the same conversation area, both must compute the **same `uid`** for the
   same person. Right now they do NOT:
   - The **website** (PHP licence engine, 2026-12-24) uses `uid = spx-w<website user id>`.
   - The **device** service (Python, `admin-center/acenter/accounts.py:342` `uid_for`) uses `auth_uid` or
     `spx-<admin-center account id>`.
   The website is PHP on shared hosting with no public Python/Admin-Center service, so the device call
   `POST /device/v1/remote/token` has no public home. **Recommended (all-PHP; finalized with the website session
   2026-12-24):** `POST https://spectranox.in/api/device-remote.php` (a real file path on purpose — the live host
   ignores `.htaccess`). The laptop sends `{key_hash, machine, token}` — NOT the licence key: `key_hash` (32 hex),
   `machine` (24 hex), `token` (the 64-hex account token it already uses for register/credits). PHP recomputes and
   compares the token, checks the licence is active + the machine activated/not blocked, finds the licence's website
   user, and mints a Firebase token for `uid = spx-w<that user id>` (claim `{machine}` only, never `app`; Google
   exchange server-side, so the laptop holds no web key). Answers per REMOTE-CONTROL.md §3:
   `{ok:true, uid, id_token, expires, db}` / `{ok:false, reason:"no_account"|"off"|"blocked"|"unavailable"}` /
   `4xx {error:{code,message}}`. The device reaches it via a NEW signed setting **`endpoints.remote`** (NOT
   `endpoints.account`, which also serves register/recovery/credits the website lacks). Only website-issued licences
   resolve to a user; others get `no_account`. (Alternative: host the Python service publicly — more moving parts.)
   **Your decision:** approve the PHP endpoint and publish `endpoints.remote` in the signed config; then the website
   builds it and I point the laptop's remote-token call at it.
3. **(owner) Publish the new database rules.** `firebase-rules.json` adds the `remote/<uid>` node. Test in the
   Firebase **Rules playground** first (per [[spectranox-control-plane]]), then Publish. This changes your security
   settings, so it is your step.

## Phase 1 — turn the feature on at the vendor (owner, via Admin Center)

4. **(owner) Enable remote in the signed config / licence.** Until this is set, the token endpoints answer
   `reason:"off"`. In the Admin Center set `remote.enabled` in the signed config (and/or give the `remote` feature to
   the editions that should have it), then publish the signed config (same signing step as other config changes).

## Phase 2 — website wires the page (website session)

5. **(website) Deploy the page.** Copy `live-build/security/remote-web/index.html` into the site; this folder is the
   source of truth.
6. **(website) Add the server call + inject config.** With the person signed in, call `POST /site/v1/remote-token`
   (signed like every `/site/v1` call); on `ok` inject `window.SPX_REMOTE = {uid, customToken, db, devices,
   firebase:<web config>}` **before** the page script. On `ok:false, reason:"unavailable"` show "Remote control is
   not available yet." The web config is the website's to hold.
7. **(website) Privacy wording.** Reword the website privacy page to match the Settings text (saving conversations +
   remote control are off until the user turns them on; only the user can read their conversations).

## Phase 3 — device side (test machine; mostly auto)

8. **(auto) The device programs ship on test machines.** `apply-control.sh` installs `spectranox_chat.py`,
   `spectranox_remote.py` and the `spectranox-chat` command, and makes `/var/lib/spectranox/chat` (0700).
9. **(user) Turn it on at the laptop.** Off by default. Turn on in Settings or on the conversation page
   (`POST /api/link {"on":true}`); the laptop then checks in and appears online in the website page within ~150 s.

## Phase 3b — device-side changes (me, on the owner's go; the website PHP endpoint is built + tested 2026-12-24)

The website session built `spectranox.in/api/device-remote.php` to the finalized shape and tested it against the real
`spectranox_remote.py` / `spectranox_chat.py` (read-only) with stand-ins — online, say, ask, allow, deny, stop, and
turn-off all work. When the owner says go (and publishes `endpoints.remote`), I make three changes to the device:
1. **Use `endpoints.remote` for the remote-token call**, leaving `endpoints.account` as it is (register, recovery,
   credits still use it). Set `endpoints.remote = "https://spectranox.in/api/device-remote.php"`; the endpoint also
   accepts the `/device/v1/remote/token` suffix, so the device's existing `_post` works unchanged with that base.
2. **Back off when the token answer is not ok.** Today `_mirror_loop` retries ~1 s and `_inbox_loop` ~2 s, so a
   refused laptop hammers the website (which allows 20 calls / 5 min per laptop, then 429). Change to a backoff:
   start ~30 s, grow to ~5 min, reset on success.
3. **Surface the real reason.** `token_getter` currently collapses every error to "unavailable", so `proof_failed`
   vs `not_activated` can't be told apart on the laptop — pass the real `reason` through so the user gets the right
   message (e.g. "activate this licence first" vs "could not verify the licence").
Not yet done — waits for the owner's go. These are device files (`llm/spectranox_remote.py` and where `build_link`
sets endpoints); back up before editing.

## Phase 4 — end-to-end test with LIVE Firebase (me) — the real proof, needs Phase 0

Once the web key + public account service + published rules + enable are in place, on a run-15 test machine:
- Turn on remote control; confirm the laptop shows **online** (green dot) in the website page.
- From the page: open a conversation, send a command → it runs on the laptop under the same rules/limits/credits;
  a risky step shows **Allow/Deny** in the page AND at the laptop, first answer wins, 10-min no-answer = denied.
- Confirm the database rules in practice: the user reads only their own `remote/<uid>`; a second account cannot.
- This is the part **not yet tested** (the stub test on 2026-12-24 proved only the page's own logic).

## Phase 5 — decisions for the owner

- **Multi-laptop sync:** conversations sync across a user's laptops only for **website accounts**; a
  device-registered account is tied to its one laptop (verified in tests). Decide whether to widen it (would need a
  device account linked to a website login).
- **Which editions get remote** (the `remote` licence feature) and whether it is on for all by default.

## Phase 6 — bake (only on your word)

- Fold into the ISO (the install is already in `apply-control.sh`); point the dock's last slot / a Settings entry at
  the conversation page (a home-ui step, [[spectranox-os-home-ui]]).

## What can be done now, before Phase 0

The only thing blocking a real end-to-end test is the web key + a public account service. Without waiting for those,
**(me)** can run a **staging end-to-end test** using the Firebase **Local Emulator Suite** (fakes Auth custom-token
sign-in + the Realtime Database with the real `firebase-rules.json`), driving the real device code
(`spectranox_remote.py`) and the real page together. That would exercise the whole loop — token, rules, device
check-in, message down, approval up — with no real keys, and catch anything the stub could not. Say the word and I
set that up.
