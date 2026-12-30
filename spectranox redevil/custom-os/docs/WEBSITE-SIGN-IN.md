# Opening the website already signed in (owner, 2026-12-26: "Confirm once")

A person presses Upgrade, Get this plan, Buy credits or Account in Spectranox OS and lands on the right page of the
website, signed in. The first time on a laptop they sign in themselves and press "Connect this laptop"; after that it is
automatic. One licence can be on several computers used by different people, so **a licence alone never signs anyone in**.

## Address
`POST <site>/api/os-link.php`, JSON in and out, `Cache-Control: no-store`. Errors: `{"error":{"code","message"}}`.
Numbers in hex are lower case. Nothing secret is ever in a query string that reaches the website, in a log or in an error.

### From the laptop (no session; https only, except a loopback test host)
The first three fields are the existing licence proof, checked exactly as `device-remote.php` does (key hash, machine,
HMAC of "spectranox-account-v1"; licence active; device activated and not blocked). `laptop` is a random secret of this
laptop AND this system user; the website stores only its SHA-256.

1. `{"action":"ticket","key_hash":32hex,"machine":24hex,"token":64hex,"laptop":64hex,"to":"plans","port":47123}`
   -> `{"ok":true,"url":"<site>/os#t=<64hex>","linked":true|false}`. `port`: the loopback port the laptop listens on, 1024-65535,
   or 0. Ticket: 256 random bits, stored hashed, one use, 120 seconds.
2. `{"action":"finish", ...proof..., "laptop":64hex, "code":64hex}` -> `{"ok":true,"name":"Asha","email":"a***@example.com"}`.
   Only now is the link active. The code must belong to a ticket made with the same `laptop`, one use, 120 seconds.
3. `{"action":"status", ...proof..., "laptop":64hex}` -> `{"ok":true,"linked":bool,"name","email"(masked)}`
4. `{"action":"unlink", ...proof..., "laptop":64hex}` -> `{"ok":true}`; ends the link and its sessions.

`to` is one of `plans`, `account`, `credits`, `buy:<edition>`, `buy:<edition>:<offer>` (edition `[a-z]{1,40}`, offer
`[a-z0-9-]{1,32}`). The website maps it to its own path; an address is never accepted from outside.

### From the browser
Page `/os` takes `#t=` from the address, removes it from the address bar and history at once, sends it in a POST body.

5. `{"action":"open","ticket":64hex}`
   - active link -> `{"state":"signed_in","session_id":...,"to":"/portal/...","name","email"}`: a LAPTOP SESSION (below).
   - no link -> `{"state":"connect","connect":64hex,"to":...}` (10 minutes, one use). The person signs in or signs up the normal way
     (choice of plan kept), or is already signed in, and sees "Connect this laptop?" with the account's e-mail and Connect / Not now.
     Not now goes on to the page without connecting.
   - A browser already signed in keeps its own session. If it belongs to another account the page asks which to use.
6. `{"action":"connect","connect":64hex}` with a FULL session -> `{"return":"http://127.0.0.1:<port>/done?code=<64hex>"}`.
   The browser goes there. **The link is not active until the laptop itself has called `finish`**: a connect page sent to
   somebody else's browser cannot reach the sender's laptop, so it connects nothing.
7. The person's own list of connected laptops, with Remove, on the account page (full session needed to remove).

## Laptop session
- Its own table, token stored hashed; never touches `users.session_id`, so other devices stay signed in.
- 2 hours without use, 12 hours at most.
- **Deny by default:** `guard_user()` treats it as not signed in unless the endpoint opted in explicitly. Opted in: own name and
  masked contact details, editions/offers/prices, own orders without keys, creating and paying an order, sign-out.
- A licence key is shown only for an order created in that same laptop session. Everything else (other keys, e-mail, phone,
  password, two-step, remote control, conversations, devices, files, messages) answers 401 `confirm_needed`; the page then shows
  "Confirm it's you" and the normal sign-in, and returns to where the person was.
- Never for staff or admin roles, nor for a disabled account. Role is checked on every request, not only at the start.
- Changing the password, disabling the account, blocking the device or revoking the licence ends links and sessions.
- Connecting and removing a laptop is written to the activity log and mailed to the person if mail is set up.
- Limits per laptop, per address and per ticket, with the website's own rate functions.

## On the laptop
- The control service (root) makes the request; Settings never sees the licence proof or the `laptop` secret.
  The secret is kept per system user, root-only (0600).
- `finish`: a listener on 127.0.0.1 only, free port, one use, 10 minutes, accepts only GET /done with a 64-hex code,
  answers with a redirect to the website page and nothing else, then closes.
- The returned address must be on the configured website's own host and `/os`; otherwise it is not opened.
- **It never gets in the way:** no licence, no internet, any refusal or 4 seconds without an answer opens the ordinary page as today.
- Settings, License page: "Website account": who is connected, with Disconnect.
- Plain words only; no address, code or exception text in any message.
