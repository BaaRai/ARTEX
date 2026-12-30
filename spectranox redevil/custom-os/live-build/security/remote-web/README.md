# Spectranox remote-control page — integration spec (for the website session)

`index.html` here is the **production** conversation page a signed-in user opens on the Spectranox website to
control their own laptop from anywhere — like Claude Code's remote control: the laptop does the work, the page only
shows the conversation and sends messages. **This folder is the source of truth; the website copies it in.**
Author: Manoj Koravangi.

Verified 2026-12-24 against a local stub (fake Firebase + seeded data): renders and works on **desktop and mobile**
(sidebar collapses to a "Devices" drawer), no console errors. Design refreshed to a security-console look (shield
identity, a "Secure" channel pill, sender avatars, grouped messages, a working/typing indicator, quick-action chips,
a circular send button). The message area is now a **renderer registry** (see Extensibility) — verified rendering
the AI markdown, a console tool card (status chip + collapse), a report card (fields + severity + tags), a metrics
bar card, a plan/checklist card, a file card, an approval (Allow/Deny) card, and — importantly — an **unknown
future type falling back gracefully** so newer laptops never break an older page. It is NOT yet live-Firebase tested.

## What the page already handles (so you don't rebuild it)

- Connection status pill (Connecting / Connected / Not connected); auth-failure and "not set up" error states.
- Device list with a live online dot (checked in < ~150 s) and "Last seen …"; offline banner when the picked
  device is down.
- Conversation list with titles + relative time, "+ New", empty states.
- Message types: user bubble, AI bubble, tool-result card (name + args + output), approval card with Allow/Deny and a
  resolved "✓ Allowed / ✗ Denied", system notes; timestamps; auto-scroll that sticks to the bottom.
- Composer: auto-growing textarea, Enter to send / Shift+Enter newline, disabled until a device is picked.
- Responsive (mobile drawer), keyboard-accessible rows, `prefers-reduced-motion`, a trust footer.
- **Light + dark theme** with a top-bar toggle (defaults to the OS `prefers-color-scheme`, remembered in
  `localStorage` as `spx-theme`, set in `<head>` so there is no flash).
- **Free-plan lock**: if the injected global has `locked:true` the page shows a "Remote control is part of a
  paid plan" screen with an Upgrade button and a disabled composer (see Plan-gating).
- It holds **no secret**; everything comes from `window.SPX_REMOTE`. It reads only `remote/<uid>` and writes only the
  inbox (enforced by the database rules).

## Extensibility (built to grow — add features without touching the core)

Every conversation item is drawn by a **renderer** chosen from a registry by the item's `t` (type). New features are
new item types with their own renderer; the laptop just writes the richer item and the page draws it. Unknown/future
types fall back to a safe "new item — update the page" card, so a newer laptop and an older page never break each
other (forward- and backward-compatible). Items may carry extra fields; renderers read what they know and ignore the
rest.

- **Register a renderer** (from this file, or a later bundle the website loads after it):
  ```js
  window.SPX.register("scan_report", (item, ctx) => {
    return ctx.el("div","card", /* …build from item fields… */);
  });
  ```
  `ctx` gives `el`, `esc`, safe `md` (markdown), `icon`, `clockOf`, `ago`, `copy`, `answer`.
- **Register a command** (shows in the Ctrl/⌘-K command palette AND as a `/slash` command in the composer):
  ```js
  window.SPX.command({ slash:"scan", title:"Scan a website", hint:"Recon a site you own",
    run:(arg, c) => arg ? c.send("Run a recon scan of "+arg) : c.fill("Run a recon scan of ") });
  ```
  The command context `c` gives `send`, `fill`, `newConversation`, `clearView`.
- **Built-in types today:** `user`, `ai` (markdown), `markdown`, `tool` (status + collapsible), `note`, `status`,
  `ask`/`answer` (approvals), `report` (key/values + severity + tags), `metrics` (bars), `plan` (checklist), `file`,
  `image`, `error`, and `unknown` (the graceful fallback).
- **Roadmap this already supports** (just emit the item from the laptop; add a renderer if you want a custom look):
  streaming/partial tokens, rich attachments & image/PDF previews, scan/vuln reports, charts & dashboards, multi-step
  task/plan progress, citations, inline diffs/patches, maps, and voice-note transcripts. Multi-device & multi-session
  switching, quick-action chips, a composer, and a **command palette (Ctrl/⌘-K) with `/slash` commands** (device &
  conversation quick-switch + built-in actions, keyboard-driven) are already in; in-conversation search and streaming
  token updates are natural next additions on top of this structure.
- **Safety:** all text is HTML-escaped; `md()` only emits a whitelisted set (bold, inline/fenced code, links limited
  to http(s), line breaks); links open with `rel="noopener noreferrer"`. The `SPX_REMOTE` contract and the
  `remote/<uid>` read + inbox-write scoping are unchanged.

## What the website does (three things)

1. **Serve the page behind sign-in.** Add it as an authenticated route in the Spectranox site (suggested
   `/securityos/remote` or `/portal/security-os/remote`). It is a full-screen app view; the site chrome is optional.
   Easiest professional path: a thin route that returns this file with the inject block (below) filled in server-side.

2. **Mint the token + inject config.** Server-side, with the person signed in, call the account service
   `POST /site/v1/remote-token` (signed like every `/site/v1` call, person proven per SITE-API.md; needs a recent
   sign-in). On `ok`, inject this **before** the page's own script:
   ```html
   <script>
     window.SPX_REMOTE = {
       uid: "<uid>", customToken: "<custom_token>", db: "<db>",
       devices: [ /* devices[] from the response */ ],
       firebase: { apiKey:"…", authDomain:"…", projectId:"spectranox-os", databaseURL:"<db>" },
       account: "https://spectranox.in/securityos"
     };
   </script>
   ```
   The Firebase **web config** is the website's to hold (from the owner's `firebase-web.json`; keep it server-side,
   render it into the page — it is a public web key but still only inject it for signed-in users). On
   `ok:false, reason:"unavailable"` (owner has not added the keys) or `reason:"off"` (vendor switched remote off),
   render a plain "Remote control is not available yet." instead of the app.

3. **Privacy wording.** Match the Settings text on the site's privacy page: saving conversations and remote control
   are **off until the user turns them on** (at the laptop); only the user can read their conversations; the laptop
   only reaches out — nothing on it listens.

## Plan-gating (free vs paid) — shown to everyone, disabled for free

Remote control is a paid feature: show the page/menu entry to **every** signed-in user, but **lock it for
free plans**. Two layers, keep both:

- **Website (what the user sees).** For a free-plan user, inject the locked shape (no token needed):
  ```js
  window.SPX_REMOTE = { locked:true, upgradeUrl:"https://spectranox.in/securityos/license" };
  ```
  The page renders the "Remote control is part of a paid plan" screen with an **Upgrade** button (uses
  `upgradeUrl`, else `account`), a "Free plan" status pill, and a disabled composer. For a paid user, inject
  the full object with `customToken` as usual. Decide free vs paid from the user's plan, or simply inject
  `locked:true` whenever `/site/v1/remote-token` answers `reason:"off"`.
- **Control plane (the real gate).** Give the `remote` licence feature to the **paid editions only**
  (Security, Ultimate) and NOT the free/student edition. Then even with a token a free licence is refused —
  `le_remote` / `device-remote.php` return `reason:"off"` when `features.remote === false` — on top of the
  global `remote.enabled` master switch. Set the per-edition feature in the Admin Center editions. The
  website lock is the UX; the per-edition feature is the enforcement.

## Depends on (owner, not the website)

- `firebase-web.json` in the key folder; the new database rules **published**; the `remote` feature enabled in the
  signed config/licence. Until these exist the `/site/v1/remote-token` call returns `unavailable`/`off` and the page
  shows the "not available yet" message — so you can integrate and ship the route now; it lights up when the owner
  finishes those steps. Full plan: `docs/REMOTE-CONTROL-LIVE-SETUP.md`. Whole contract: `../REMOTE-CONTROL.md`.
