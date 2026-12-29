# Live Multi-Account Browser Sessions

The ARTEX browser extension (`extension/`) can record HTTP traffic and sync two
live browser sessions simultaneously — one in a **Normal** window and one in an
**Incognito** window — into ARTEX's RAM-only session vault for `AuthMatrix`
authorization testing.

Because authentication happens in your regular browser, targets protected by
SSO, MFA/2FA, Passkeys/WebAuthn, hardware keys, CAPTCHAs, or enterprise
password managers work without scripting login flows or exposing raw cookies to
the LLM.

## Setup

1. Open `chrome://extensions` (or `edge://extensions`), enable **Developer
   mode**, and click **Load unpacked** pointing at the repository's `extension/`
   directory.
2. Click **Details** on **ARTEX Traffic Capture** and enable **Allow in
   Incognito**. The extension runs in `"incognito": "spanning"` mode so a single
   service worker observes the Normal cookie jar (`storeId: "0"`) and the
   Incognito cookie jar (`storeId: "1"`) side by side.
3. Open the extension popup and configure:
   - **ARTEX URL**: your ARTEX server (`https://` is required for remote hosts;
     plain `http://` is allowed only for loopback addresses).
   - **Token**: your ARTEX JWT (`localStorage.artex_token`).
   - **Allowed hosts** (optional): exact hostnames or `*.domain.tld` patterns
     (defaults to the active tab's host).
   - **Sync live browser session for AuthMatrix (RAM-only)**: enabled by default.
   - **Redact Authorization / Cookie / Set-Cookie in recorded traffic**
     (optional): redacts credentials written to recorded traffic while keeping
     the RAM-only session vault functional.

## Two-Account Workflow with `AuthMatrix`

1. **Account A (Normal window)**: Log into the target as your first test
   account (for example `account_a` or `admin`). Open the popup — the header
   badge shows **Normal window** — verify the account label, and click **Start
   capture**.
2. **Account B (Incognito window)**: Open a new Incognito window and log into
   the target as your second test account (for example `account_b` or
   `customer`). Open the popup — the header badge shows **Incognito window** —
   confirm a distinct account label, and click **Start capture**.
3. **Browse the application**: Visit the pages and API actions you want tested.
   - Captured HTTP exchanges batch to `POST /api/traffic/ingest`.
   - Scoped cookies and observed auth/CSRF headers (`Authorization`,
     `X-CSRF-Token`, `X-XSRF-Token`, `X-Api-Key`, and matching auth/token/CSRF
     headers) sync continuously to `POST /api/traffic/sessions`.
   - Cookie updates (`chrome.cookies.onChanged`) and rotated auth/CSRF headers
     debounce (~400 ms) and push a fresh snapshot automatically.
4. **Run authorization checks**: `AuthMatrix` replays recorded endpoints under
   the synced session labels, swapping per-session cookies, auth headers, and
   CSRF tokens on mutating routes without ever returning raw credentials to the
   model. See [docs/identity-diff.md](identity-diff.md) for how `AuthMatrix`
   classifies responses.
5. **Stop when finished**: Press **Stop** in each window. The extension flushes
   queued exchanges, calls `DELETE /api/traffic/sessions/<label>` to revoke the
   session from server RAM, and wipes all in-memory tokens.

## Security and Privacy Guarantees

- **Zero cookies or tokens exposed to the LLM**: Synced credentials live in
  ARTEX server memory only and are injected inside the replay engine; tool
  output shows only labels, counts, header names, and opaque hashes.
- **RAM-only in the extension**: Synced cookies and observed credential headers
  are never written to `chrome.storage.local` or `chrome.storage.session`
  (extension storage holds only your server URL, ARTEX token, host scope, and
  account labels).
- **Strict scoping**: Only cookies and token headers belonging to
  `allowedHosts` are synced. Partitioned cookies require a matching
  `partitionKey.topLevelSite`. Cookies and requests for the ARTEX panel origin
  or carrying the extension's own ARTEX JWT are always excluded.
- **Redaction separation**: Turning on **Redact Authorization / Cookie /
  Set-Cookie in recorded traffic** redacts recorded exchanges sent to
  `/api/traffic/ingest` while still syncing live cookies and auth/CSRF headers
  to the ephemeral `/api/traffic/sessions` vault.
- **Label rules**: Labels must match `^[A-Za-z0-9_-]{1,24}$`, cannot use
  reserved names (`anon`, `signed_out`, `signed-out`), and must be distinct
  between concurrent Normal and Incognito captures.

## `chrome.webRequest` Fallback

Some login flows (such as browser password manager iframes or an already-open
DevTools window) temporarily refuse `chrome.debugger.attach`. When that happens,
the extension automatically falls back to **`webRequest` mode**:

- Captures in-scope request URL, method, headers, status code, live token
  headers, and `chrome.cookies` sync (response bodies are omitted in fallback
  mode).
- Applies the same host scope, panel-origin exclusion, extension-JWT exclusion,
  and optional header redaction.
- Automatically upgrades back to **`debugger` mode** (restoring full response
  body capture) once the tab finishes its next navigation, or immediately when
  you click **Retry debugger**, without losing queued exchanges or synced
  session state.

## Server API Contract

- `POST /api/traffic/sessions` (`Authorization: Bearer <token>`) — upserts a
  RAM-only session snapshot (`label`, `jar`, `sites`, `cookies`, `tokens`).
- `DELETE /api/traffic/sessions/<label>` (`Authorization: Bearer <token>`) —
  revokes and deletes the RAM-only session for `<label>`.
