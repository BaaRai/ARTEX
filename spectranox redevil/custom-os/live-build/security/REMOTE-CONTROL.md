# Spectranox conversations and remote control: the contract

Owner decisions (2026-12-24):

1. The remote app is a page on the Spectranox website (a phone app may follow and uses the same contract).
2. An action that needs approval is approved in the app (Allow / Deny), under the same rules, limits and
   credits as at the laptop.
3. Saving conversations to the account and remote control are OFF until the user turns them on.
4. Only the user can read their saved conversations, enforced by database rules. The Admin Center does not
   show them.

Three parts follow this contract:

| Part | Where | What it does |
|---|---|---|
| Conversation page | `llm/spectranox_chat.py`, `llm/spectranox-chat.py`, `llm/chat-web/` | The conversation window on the laptop, the local store of conversations |
| Account link | `llm/spectranox_remote.py` | Copies conversations to the account, receives messages sent from the website page |
| Token service | `admin-center/acenter/remote.py` | Gives the laptop and the website short-lived sign-ins for the user's own area |
| Website page | `live-build/security/remote-web/` | The conversation page for the website (static files) |

## 1. Local store (laptop)

Folder `/var/lib/spectranox/chat/` (root only, mode 0700). One folder per conversation:

```
sessions/<sid>/meta.json      {"sid", "title", "created", "updated", "state"}
sessions/<sid>/items.jsonl    one item per line, append only
```

`sid` is 16 lowercase hex characters. `state` is `idle`, `working` or `waiting` (waiting for an approval).
Times are whole seconds since 1970 (UTC).

An item:

```
{"n": 12, "ts": 1798100000, "t": "user",   "text": "...", "from": "device" | "remote"}
{"n": 13, "ts": ..., "t": "ai",     "text": "..."}
{"n": 14, "ts": ..., "t": "tool",   "name": "nmap_scan", "args": "{...}", "text": "output ..."}
{"n": 15, "ts": ..., "t": "ask",    "ask": "<8 hex>", "name": "nmap_scan", "args": "{...}", "why": "..."}
{"n": 16, "ts": ..., "t": "answer", "ask": "<8 hex>", "allow": true, "from": "device" | "remote"}
{"n": 17, "ts": ..., "t": "note",   "text": "..."}          progress and status lines
```

`n` counts from 1 inside a conversation. `text` is at most 8000 characters; longer output is cut and ends
with a line saying so. Every text passes `redact_secrets` before it is stored. No item carries an error
trace, a file path of the program, or a server address (owner rule: errors show no internals).

## 2. The user's area in the database

Everything is under `spectranox/remote/<uid>/`. `<uid>` is the account's sign-in id (see section 3).

```
devices/<machine>                 {"name", "seen", "version", "on"}        written by that laptop
sessions/<machine>/<sid>/meta     {"title", "created", "updated", "state"} written by that laptop
sessions/<machine>/<sid>/items/<n>   an item of section 1 (without "n")    written by that laptop, create only
inbox/<machine>/<cid>             a message for the laptop                 written by the website page, create only
done/<machine>/<cid>              {"ts", "ok", "why"}                      written by that laptop
```

`<machine>` is the 24-hex machine id. `<cid>` is `<ts in ms, 13 digits>-<8 hex>`; it sorts by time.

An inbox message is one of:

```
{"k": "say",    "ts": ..., "sid": "<sid or 'new'>", "text": "..."}     at most 4000 characters
{"k": "answer", "ts": ..., "sid": "...", "ask": "<8 hex>", "allow": true | false}
{"k": "stop",   "ts": ..., "sid": "..."}
```

The laptop ignores a message that is older than 10 minutes, that it has already answered (`done`), or that
names an approval it is not waiting for; it writes the reason to `done`. It handles one message at a time
per conversation.

`devices/<machine>/seen` is rewritten every 60 seconds while the link is on; the page shows a laptop as
"online" when `seen` is less than 150 seconds old. `on: false` is written when the user turns the link off.

### Rules

```
"remote": {
  "$uid": {
    ".read": "auth != null && auth.uid === $uid",
    "devices":  { "$machine": { ".write": "auth != null && auth.uid === $uid && auth.token.machine === $machine" } },
    "sessions": { "$machine": { ".write": "... && auth.token.machine === $machine" } },
    "done":     { "$machine": { ".write": "... && auth.token.machine === $machine" } },
    "inbox":    { "$machine": { "$cid": { ".write": "auth != null && auth.uid === $uid && auth.token.app === true && !data.exists() && newData.exists()" } } }
  }
}
```

The file `firebase-rules.json` carries the full text with field lists and size limits. A laptop's sign-in
carries the claim `machine`; the website's carries `app: true`. So the website page cannot write a
conversation, and a laptop cannot write a message to itself or to another laptop. Publishing the rules is
the owner's step (ask first, test in the Rules playground).

## 3. Sign-ins (token service)

The laptop holds no Firebase web key. It asks the account service:

```
POST <endpoints.account>/device/v1/remote/token   {"key_hash", "machine", "token"}
 -> 200 {"ok": true, "uid": "...", "id_token": "...", "expires": <seconds>, "db": "https://..."}
 -> 200 {"ok": false, "reason": "no_account" | "off" | "blocked" | "unavailable"}
```

`token` is the account token the laptop already holds. The service checks it, finds the account that owns
this laptop, makes a Firebase custom token for that account with the claim `machine`, exchanges it at
Google for an ID token (the web key stays on the server) and returns the ID token. It lasts one hour; the
laptop asks again ten minutes before the end.

`reason: "off"` means the vendor has switched remote control off (signed config `remote.enabled`, or the
licence's feature `remote`). `uid` is the account's Firebase id when it has one, otherwise `spx-<account id>`.

The website asks through the website door:

```
POST /site/v1/remote-token   (signed like every /site/v1 call; the person proven as SITE-API.md says)
 -> {"ok": true, "uid": "...", "custom_token": "...", "db": "https://...", "devices": [{"machine", "name"}]}
```

The custom token carries `app: true`; the page signs in with it using the Firebase web SDK.

## 4. Safety rules of the link

- Off by default. Turning it on is done at the laptop, in Settings or on the conversation page, by the
  person using it. Turning it off stops the link at once and writes `on: false`.
- The laptop only ever opens connections outward (HTTPS). Nothing listens for the internet.
- A message from the website goes through the same door as a typed one: prompt rules, scope, vendor
  policy, limits, credits. It is recorded with `from: "remote"`, and the guardrail audit records the
  initiator as `remote`.
- An action that needs approval waits for Allow or Deny. Both the laptop and the website page can answer;
  the first answer counts. With no answer in 10 minutes it is denied.
- A tool the vendor set to "ask" is confirmed every time; "allow for the rest of this turn" never covers it.
- While the link is on, the laptop's top bar shows it.
- The vendor can switch the feature off for everyone, an edition, a licence or a device.

## 5. Local conversation page

`spectranox-chat` serves the page on `127.0.0.1` only, with the same protections as Spectranox Studio
(Host check, one-time token turned into an HttpOnly SameSite=Strict cookie, Origin check and a header
token on every change).

```
GET  /api/sessions                      list
POST /api/sessions                      new conversation
GET  /api/sessions/<sid>?after=<n>      meta + items after n
GET  /api/sessions/<sid>/events?after=<n>   server-sent events: one item per event, and "meta" events
POST /api/sessions/<sid>/say            {"text"}
POST /api/sessions/<sid>/answer         {"ask", "allow"}
POST /api/sessions/<sid>/stop
GET  /api/link                          {"on", "account", "online", "why"}
POST /api/link                          {"on": true | false}
```

## 5a. Connecting a phone (2027-01-01)

A phone does not connect to the laptop. It opens the website's remote control page
(`https://spectranox.in/portal/security-os/remote`), the person signs in there, and the website
carries the messages as in sections 2 to 4. So nothing new listens on the laptop and no pairing
secret exists.

- **Settings, Remote control page:** the title row holds the switch (right edge) and the button
  "Connect a phone". The button shows a code to scan (drawn by the window itself, `qr_matrix()`
  in `home-ui/spectranox-settings.py`, no other program), three steps, the address with "Copy
  link", and the paragraph on what is sent. The code holds the address only: no name, key or
  number of the computer. The address is `endpoints.remote_page` when the settings service names
  one (a secure web address), else the one above. The long description is no longer on the page;
  it is the switch's hint and the small print of that pop-up (owner, 2027-01-01).
- **Desktop widget "Remote control"** (`RemoteWidget` in `home-ui/spectranox-shell.py`): state
  (Off / On, connecting / Connected, from the same small file as the top-bar light), the switch
  (`remote_set_on` of the library, loaded only when the switch is used; a refusal opens the
  Settings page, which says why) and "Connect a phone" (`spectranox-settings --page remote
  --phone`). It is not on the desktop until an administrator adds it (top-bar menu, Widgets).

## 6. What is needed from the owner before it works for real users

1. A public HTTPS address for the account service (already open: `endpoints.account`).
2. The Firebase web key of project `spectranox-os`, placed in the key folder as `firebase-web.json`
   (`{"apiKey": "..."}`). It stays on the server.
3. Publishing the new database rules.
4. The website session adds the page of `remote-web/` to the website and the `/site/v1/remote-token` call.
5. The reworded privacy text on the website's privacy page (Settings carries the same words).
