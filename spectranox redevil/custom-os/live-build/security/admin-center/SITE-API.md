# The website API

How the product's website and the Admin Center work together, for whoever builds the website.

People register on the website with a verified phone number, see their licence key there and type
it into Spectranox Security OS. The website never touches the licence database, the signing key or
the ledger: it asks the Admin Center, and the Admin Center answers for one signed-in person at a
time.

```
 person's browser            the website's server                the Admin Center
 ----------------            --------------------                ----------------
 signs in on the website
 (phone verified by a
  WhatsApp code, or Firebase)
        +------------------>  signs a request with its key
                                     |   POST /site/v1/account  {person}  or  {id_token}
                                     +--------------------------------->  checks the website's signature
                                                                          checks the person (see below)
                                                                          makes or finds the account
                                     <---------------------------------+  account, licences, the Free Edition offer
        <------------------+  shows the page
```

## The two checks

1. **The website.** Every request is signed with a key an administrator made in the Admin Center
   (Website, Keys of the website's server). A request without a good signature is refused and
   written to the audit log; five of them from one address within ten minutes raise a security
   alert.
2. **The person**, in the way the administrator chose (Admin Center, Website, "Who proves the
   person"). Every call about a person carries one of these, never both:

   | Chosen in the Admin Center | The request carries | Who vouches that the phone number was verified |
   |---|---|---|
   | The website's own sign-in | `person`: what the website verified itself (below) | the website: the Admin Center believes its signed request |
   | Firebase sign-in, checked here | `id_token`: the person's Firebase ID token, fresh from the browser (`firebase.auth().currentUser.getIdToken()`) | Google: the Admin Center checks Google's signature on the token itself |

   With Firebase, a leaked website key alone cannot act for anybody. With the website's own
   sign-in, the website's key stands for every person: whoever holds it can ask for any account's
   licence keys. That is why the Admin Center then warns about a key that works from any address,
   and raises an alert when many keys are shown within minutes. Limit the key to the website
   server's address (Website, Addresses).

The website's server therefore needs: the Admin Center's address, a key ID and its secret. It does
**not** need the Firebase Admin SDK for these calls. Keep the secret in server-side configuration
only: never in a page, in JavaScript or in the repository.

### `person`: what the website says about the signed-in person

Used when the administrator chose "The website's own sign-in":

```json
{"person": {"id": "1042",
            "phone": "+919876543210",
            "phone_verified_at": "2026-12-23T10:15:00Z",
            "phone_channel": "whatsapp",
            "email": "asha.rao@example.com",
            "email_verified": true,
            "signed_in_at": "2026-12-23T10:40:00Z"}}
```

| Field | Required | What it is |
|---|---|---|
| `id` | yes | the website's own account id: stable, never reused, 1 to 128 of `A-Z a-z 0-9 . _ : @ -` (a number is taken as text) |
| `phone` | when verified | the number with its country code, as the website verified it |
| `phone_verified_at` | with `phone` | when the website verified it (ISO 8601 with its zone, `Z` for UTC). A phone without it counts as *not* verified |
| `phone_channel` | no | how: `whatsapp`, `sms`, `call` or `other`. Only written to the audit log |
| `email`, `email_verified` | no | the address, and whether the website verified it (`true` only after a code or link was confirmed) |
| `signed_in_at` | yes | when the person last signed in on the website (ISO 8601 with its zone). Calls that show a key or give a code need it to be recent |

Times may be up to a minute ahead (clocks differ); later than that, or not a time, is refused.
Send only what the website really verified: the Admin Center joins an existing account to this
person on a verified phone number or a verified e-mail address.

## Signing a request

Every call is `POST`, with a JSON object as the body (`{}` when there is nothing to send).

```
signature = hex( HMAC-SHA256( secret, "<timestamp>.<nonce>.POST.<path>." + body ) )
```

| Header | Value |
|---|---|
| `Content-Type` | `application/json` |
| `X-Spectranox-Key` | the key ID, `sk-` and 12 hex digits |
| `X-Spectranox-Timestamp` | the time now, in seconds since 1970 (accepted within 5 minutes) |
| `X-Spectranox-Nonce` | 16 to 64 characters of `A-Z a-z 0-9 _ -`, new for every request |
| `X-Spectranox-Signature` | `sha256=` and the signature |

`<path>` is the path as requested, for example `/site/v1/account`. The body is signed exactly as it
is sent, byte for byte: encode the JSON once and use that one string for both. A request must not
carry an `Origin` header (a browser adds one; a server does not): the API is for the website's
server only.

PHP (checked against the trial with PHP's own command line):

```php
function spectranox_call(string $base, string $keyId, string $secret, string $name, array $body = []): array
{
    $path  = '/site/v1/' . $name;
    $json  = json_encode($body === [] ? new stdClass() : $body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    $stamp = (string) time();
    $nonce = rtrim(strtr(base64_encode(random_bytes(18)), '+/', '-_'), '=');
    $sig   = hash_hmac('sha256', "$stamp.$nonce.POST.$path.$json", $secret);
    $ch = curl_init($base . $path);
    curl_setopt_array($ch, [
        CURLOPT_POST => true, CURLOPT_POSTFIELDS => $json, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 15,
        CURLOPT_HTTPHEADER => [
            'Content-Type: application/json', "X-Spectranox-Key: $keyId", "X-Spectranox-Timestamp: $stamp",
            "X-Spectranox-Nonce: $nonce", "X-Spectranox-Signature: sha256=$sig",
        ],
    ]);
    $text   = curl_exec($ch);
    $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    return [$status, json_decode($text ?: '{}', true)];
}
```

The same in Python is `tests/siteclient.py`.

Building `person` in PHP from the website's own `users` row (the column names are an example):

```php
function spectranox_person(array $user, int $signedInAt): array
{
    $person = ['id' => (string) $user['id'], 'signed_in_at' => gmdate('Y-m-d\TH:i:s\Z', $signedInAt)];
    if (!empty($user['phone']) && !empty($user['contact_verified_at'])) {
        $person['phone'] = $user['phone'];                        // +919876543210
        // contact_verified_at is taken to hold UTC here: convert it first if the website stores local time
        $person['phone_verified_at'] = gmdate('Y-m-d\TH:i:s\Z', strtotime($user['contact_verified_at'] . ' UTC'));
        $person['phone_channel'] = 'whatsapp';
    }
    if (!empty($user['email'])) {
        $person['email'] = $user['email'];
        $person['email_verified'] = !empty($user['email_verified_at']);
    }
    return $person;
}

[$status, $answer] = spectranox_call($base, $keyId, $secret, 'account',
    ['person' => spectranox_person($user, $_SESSION['signed_in_at']), 'name' => $user['name']]);
```

## The calls

All under `/site/v1/`. An answer is JSON with status 200. A refusal has a 4xx or 5xx status and
`{"error": {"code": "...", "message": "..."}}`: the message is written for the person and can be
shown as it is; the code is for the website's own logic.

### `ping` and `catalog`: no person involved

`ping` `{}` answers `{"ok": true, "time": "...", "key": "Website (production)", "mode": "live",
"can_issue": true, "calls": [...]}`. Use it for a health check.

`catalog` `{}` answers what a pricing or sign-up page needs:

```json
{"editions": [{"id": "student", "label": "Free Edition", "rank": 1, "max_devices": 1, "max_tier": "4b",
               "features": ["ai.offline", "ctf", "updates"]}, "..."],
 "free": {"enabled": true, "edition": "student", "credits": 100},
 "links": {"buy_url": "https://...", "account_url": "https://...", "support_url": "https://..."},
 "requires": {"phone": true, "email": false, "fresh_sign_in_minutes": 60},
 "recovery": true}
```

Always show an edition by its `label`, never by its `id`: the names are set in the Admin Center and
can change; the ids do not.

### `account`: "this person has just signed in"

Call it after every sign-in. It makes the account the first time and finds it afterwards.

```json
{"person": {"id": "1042", "phone": "+919876543210", "phone_verified_at": "2026-12-23T10:15:00Z",
            "signed_in_at": "2026-12-23T10:40:00Z"},
 "name": "Asha Rao",
 "email": "asha.rao@example.com",
 "consent": {"terms": "2026-12", "at": "2026-12-23T10:00:00Z"}}
```

Only `person` (or, with Firebase, `id_token` in its place) is required. Below, `"person": {...}`
stands for either. The phone number is taken from `person` or the token, never from anywhere
else. The top-level `email` is used only if neither carries one, and is then stored as *not
verified*; `name` is used when the account has none yet; `consent` records which terms the person
accepted on the website.

```json
{"account": {"id": "u-3f9c...", "name": "Asha Rao", "email": "asha.rao@example.com", "email_verified": false,
             "phone": "+919876543210", "phone_verified": true, "created": "2026-12-23T10:00:02Z"},
 "created": true, "linked": false, "email_note": "",
 "licences": [],
 "free": {"available": true, "reason": "", "message": "", "edition": "student",
          "edition_label": "Free Edition", "credits": 100}}
```

* `linked` is true when an account that existed already (made by an administrator, or on a device)
  was joined to this sign-in. That happens only on a *verified* match: the same phone number, or
  the same e-mail address when it is reported as verified. An account also stays its person's when
  the administrator switches between the two ways of proving people: the next sign-in finds it by
  the verified phone number or e-mail address.
* `email_note` is `"in_use"` when the e-mail address belongs to another account and was therefore
  not stored.
* `free.reason` when not available: `off`, `has_one`, `used` (this phone number had its Free Edition
  licence before), `phone_required`, `not_live`. `free.message` is the sentence for the person.

### `licences`: the person's licences and devices

```json
{"person": {"...": "..."}, "reveal": false}
```

```json
{"account": {"...": "..."},
 "licences": [{"hash": "c89730716e3eb78ae421ccb1cf62e993", "edition": "security", "edition_label": "Security Edition",
               "state": "active", "state_reason": "", "issued": "2026-12-23T09:12:00Z", "expires": "2027-12-31",
               "max_devices": 2, "credits": 900, "key_hint": "...-UEVDA",
               "devices": [{"machine": "dc1e3be30231e24dcc702347", "name": "Home laptop",
                            "activated": "2026-12-23T09:30:00Z", "last_seen": "2026-12-23T10:41:00Z",
                            "version": "1.0.1", "blocked": false}]}],
 "free": {"...": "..."}}
```

With `"reveal": true` every licence also has `"key"`, the 29-character key to type into the OS, and
the call is written to the audit log. Revealing needs a **recent sign-in**: `person.signed_in_at`
(or the token's `auth_time`) must be within the minutes given in
`catalog.requires.fresh_sign_in_minutes`, else the answer is 403 `sign_in_again`. Ask the person to
sign in again and retry.

`state` is one of `active`, `suspended`, `cancelled`, `expired`, `revoked`, `unpublished`.
`state_reason` says why in words when an administrator gave a reason. A person who never called
`account` gets 404 `no_account`.

Paid editions are not issued through this API. An administrator gives a Security or Ultimate
licence to an account in the Admin Center (Users, the person, "Issue a licence"); it then appears
here. A payment hook can be added later.

### `free`: the Free Edition licence

```json
{"person": {"...": "..."}, "name": "Asha Rao"}
```

```json
{"account": {"...": "..."}, "issued": true,
 "licence": {"hash": "...", "edition": "student", "edition_label": "Free Edition", "state": "active",
             "credits": 100, "key": "PS8H7-G6MSB-LJWQV-HFHXA-RUBKK", "key_hint": "...-RUBKK", "devices": [], "...": "..."}}
```

It makes the account if there is none, gives the licence once, and returns the same licence on
every later call (`"issued": false`). One per verified phone number, also after the account was
removed. Needs a recent sign-in, like `reveal`. Refusals: 403 `free_off`, 409 `free_used`, 429
`free_cap` (the number an administrator allows within 24 hours is reached; the message says to try
again in a few hours), 503 `not_live`.

### `recovery-code`: a forgotten system password

```json
{"person": {"...": "..."}, "hash": "<licence hash>", "machine": "<device id from licences>"}
```

```json
{"code": "K7QM-2XPA", "valid_minutes": 15}
```

The person types the code on the machine (start it with "Forgot password", or with the boot option
`spectranox-recover`), then chooses a new password there. The code works once and only on that
device. Needs a recent sign-in. At most five in 24 hours for one account. Refusals: 404 `not_yours`, 404
`no_device`, 403 `recovery_off`, 429 `throttled`.

### `picture`: the person's own profile picture

Read it (no `image`), change it (`image`: the picture as base64), or remove it (`image`: `null`):

```json
{"person": {"...": "..."}, "image": "<base64 of a JPEG or PNG>"}
```

```json
{"account": {"...": "...", "picture": "3f9a0c21d4e5b6a7"},
 "picture": {"type": "image/jpeg", "tag": "3f9a0c21d4e5b6a7", "data": "<base64>"}}
```

`picture` is `null` when there is none. Every `account` object now carries `picture`: the version of
the picture (it changes when the picture does), or `null`; fetch the picture itself with this call
only when the version changed. Send a square picture of about 256 pixels: crop and shrink it in the
page before sending (drawing it on a canvas also drops what a camera writes into a photo). The console
takes only PNG and JPEG, 32 to 1024 pixels on each side, at most 300 KB, keeps it on the Bunny CDN
(the same storage as Skills Uprise, in the console's own folder) and shows it only to signed-in
administrators of the console. Refusals: 400 `bad_picture` (with the reason in `message`), 404 `no_account`
when the person has no account yet (call `account` first), 409 `no_file_store` while the console has no
Bunny settings.

### `offers` and `offer-check`: a lower price for some days

An administrator runs offers on the Offers page of the Admin Center: for everyone, for some groups
(Audiences page), or for one computer, licence or account. The website asks which one to show, and what a buyer pays.

`offers` `{"device": "a1b2...24 characters", "prices": {"security": 749900, "enterprise": 1649900}}`
answers at most one offer per edition:

```json
{"offers": {"security": {"id": "ny2027", "label": "New Year offer", "price_paise": 499900,
                         "ends": "2027-01-05", "scope": "all"}},
 "prices": {"security": 749900, "enterprise": 1649900}, "today": "2026-12-28"}
```

* `device` (optional): the device id the OS sent with its editions request. An offer for one
  person (`"scope": "user"`) is given only for their computer; it wins over an offer for everyone.
* `prices` (optional): the website's own normal prices in paise. An offer that is not lower than
  the normal price is not sent. Without it the Admin Center's own price list is used.
* A person (`person` or `id_token`, optional) adds the offers of that account, for the website's own pages.
* `ends` is left out when the offer has no last day. A day is a day in India (UTC+5:30).
* Put the offer into the edition as `"offer"`, unchanged, in the answer the OS reads.

`offer-check` `{"offer": "ny2027", "edition": "security", "prices": {"security": 749900},
"person": {...}, "device": "...", "order": "SX-1A2B3C4D"}` answers the price to charge when the
buyer's link carried `offer=ny2027`:

```json
{"valid": true, "edition": "security", "list_paise": 749900, "price_paise": 499900,
 "offer": {"id": "ny2027", "label": "New Year offer", "price_paise": 499900, "ends": "2027-01-05", "scope": "all"},
 "reason": "", "message": ""}
```

* Charge `price_paise` of this answer and nothing a page or a link said. With `"valid": false` it
  is the normal price, `reason` is one of `unknown`, `ended`, `not_started`, `other_edition`,
  `not_yours`, `not_lower`, `no_price`, and `message` is a sentence for the buyer.
* An offer for one person needs the buyer signed in (`person` or `id_token`) and is given when
  the account, one of its licences or one of its computers is the one the offer names. `device`
  alone proves nothing; with a signed-in buyer it counts for a computer nobody else is known to own.
* `order` (optional): the reference of the order being written. With it, a valid check is entered
  in the Admin Center's audit log; without it (a price that is only shown) nothing is recorded.

* The price list the Admin Center measures against is its own (Plans page). Once the website takes
  its prices from the Admin Center (`plans`, below), leave `prices` out of both calls: the normal
  price is then the one that buyer really has, a price of their own included.
* `"scope"` is `"all"`, `"group"` (the offer is for a group the person is in) or `"user"`. Of several
  offers that hold for somebody, their own wins, then a group's, then the one for everyone; of
  equals the lowest price.

### `plans`: what each edition is sold as

The Plans page of the Admin Center holds, for every edition, its name, normal price, what one
payment covers, the lines on its card, whether it is for sale and where its card stands; and what
some groups or one person get instead (another price, an edition hidden or shown). The website
asks instead of keeping prices of its own.

`plans` `{}` answers the list for everybody (a public price page). With `device`, `licence` and/or
a person (`person` or `id_token`) it is the list for that computer or that person:

```json
{"editions": [{"id": "security", "label": "Security Edition", "rank": 2, "free": false,
               "price_paise": 749900, "months": 12, "lines": ["2 computers", "On-device AI up to 24B"],
               "order": 2, "for_sale": true, "max_devices": 2, "max_tier": "24b",
               "offer": {"id": "ny2027", "label": "New Year offer", "price_paise": 499900,
                         "ends": "2027-01-05", "scope": "all"}}],
 "today": "2026-12-28"}
```

* Only editions that are for sale to the one who asks are in the list, in the order of the cards.
  An edition that is hidden from them is simply not there.
* `price_paise` is their normal price (`null`: no price, as for the free edition); `months` is what
  one payment covers (`0`: no end); `lines` are at most 8 lines of at most 80 characters, plain text.
* `offer` is there only when an offer holds for them today and is lower than their price.
* What a buyer pays is still decided by `offer-check` (send it without `prices`): its `list_paise`
  is the buyer's normal price and `price_paise` what to charge.

### `for-device`: everything for one computer, in one answer

The OS asks the website for its editions (`GET /api/security-os.php?editions=1&device=...`). The
website asks the Admin Center once and passes the answer on:

`for-device` `{"device": "a1b2...24 characters", "licence": "<licence hash, if the OS sent one>"}`

```json
{"today": "2026-12-28",
 "editions": ["... as in plans, each with its offer ..."],
 "notices": [{"id": "tn-1a2b3c4d5e6f", "title": "Thank you for buying early",
              "body": "As an early buyer you get the next model first.", "severity": "info",
              "created": "2026-12-28T06:30:00Z", "expires": "2027-01-10T18:30:00Z", "popup": true,
              "url": "https://spectranox.in/help", "url_label": "Read more", "scope": "group"}],
 "banners": [{"id": "b-1a2b3c4d5e6f", "title": "New Year offer",
              "text": "Security Edition for Rs 4,999 until 5 January.", "style": "offer",
              "places": ["plans", "desktop"], "ends": "2027-01-05", "scope": "all",
              "button": {"label": "See the plans", "target": "plans"}}]}
```

* Every part is already chosen for that computer and for today (a day is a day in India): pass
  `notices` and `banners` on unchanged. Nothing in the answer is about anybody else.
* `device`: the device id the OS sent, 24 characters of `0-9 a-f`; anything else counts as "no
  computer", and the answer is what everybody gets. `licence` (optional, `license` is accepted too):
  the licence hash the OS sent, 32 characters of `0-9 a-f`. It is used only to show things, and only
  while the Admin Center does not know that computer on another licence.
* A person (`person` or `id_token`, optional) gives the answer for that account, for the website's
  own pages. A sign-in that is not valid is refused as everywhere.
* `notices` holds only notices for some groups or one person. A notice for everyone (or for whole
  editions, or for one licence) is read by the OS from the licence database, as before, and is not
  in this answer. `expires`, `url` and `url_label` are left out when there is none; `severity` is
  `info`, `warning` or `critical`; at most 20 notices, the newest first.
* `banners`: at most 6, the ones for that person first, then their groups', then the ones for
  everyone. `style` is `info`, `offer` or `warning`; `places` holds one or more of `plans`,
  `licence`, `desktop`; `ends` and `button` are left out when there is none. A button never
  carries an address: `target` is `plans`, `notices`, or `edition` with the edition's id in
  `edition`. Title at most 60 characters, text at most 140, button label at most 24.
* A banner whose button would open the purchase of an edition that is not in `editions` for that
  computer comes without its button.
* The answer depends on the computer: `Cache-Control: no-store, private`, and never in a cache that
  is shared between computers. If the call fails, send the editions as before, without these parts.

What the website has to change, and what the OS receives, is in `AUDIENCE-ROLLOUT-NOTE.md`.

### `device-place`: may this computer use its licence

No person is involved. The website's `os-device.php` passes on what a laptop asks when somebody typed a
licence key, at its start and now and then. The rules are in `docs/COMPUTER-LIMIT.md`; the answer is
decided here, one question at a time, so two computers never both get the last place.

`device-place` `{"action": "take" or "check", "key_hash": "<32>", "machine": "<24>", "token": "<64>", "version": "1.2.3"}`

`token` is the proof the laptop makes from its key. It is checked before anything is told: a wrong proof
and an unknown licence both answer 403 `proof_failed`. `version` is optional and only shown.

```json
{"ok": true, "place": true}
{"ok": true, "place": false}
{"ok": false, "reason": "limit", "limit": 1}
```

* `take` follows typing the key. It takes a free place, also for a computer that was removed before.
* `check` takes nothing. `"place": false` means: there is room, but this computer has to `take` it.
* The other reasons are `removed`, `blocked` (the computer, the licence or its owner is paused),
  `revoked` and `expired`.
* A smaller plan switches nobody off: who has a place keeps it, and a new computer waits.
* `typed_ago` (whole seconds, optional, with `take`): the key was typed that long ago and got no answer
  then. A removal made after that still counts.
* `changing: true` (optional): this computer has no number of its own and is another one after each start.
  Its next start takes over the place of its earlier one; no removal of the person is used.
* With `limit` and `removed` the note `machines/<machine>` of that computer is deleted when it is about this
  licence, so that a live system cannot restore itself.
* 429 `throttled` (30 questions in 5 minutes for one computer): a typed key is not used, everything else goes
  on as it is. 403 `proof_failed`, 502 and 503 (`not_live`: no service-account key here) say nothing about a
  place. The laptop goes on as it is.

### `device-remove`: the person takes a computer off their licence

`device-remove` `{WHO, "hash": "...", "machine": "..."}` needs a recent sign-in, like `reveal`.

```json
{"name": "Computer A1B2C3", "key_hint": "...-9K2QX", "removals_left": 2, "removals_from": null}
```

The place is free at once. The computer's activation, its remote control and the note that lets it restore
itself go with it; a block stays. A person can remove 3 computers from one licence in 30 days, an
administrator as many as needed. Refusals: `not_yours`, `no_device`, `removals_used` (409, the message names
the day of the next one), `sign_in_again`. The website ends that computer's own website sign-ins itself.

## Refusals that any call can give

| Status | Code | Meaning | What the website does |
|---|---|---|---|
| 401 | `not_authenticated` | the website's signature was not accepted | fix the key, the clock or the signing; this is never the person's fault |
| 400 | `person_missing`, `bad_person` | (the website vouches) `person` is missing, or a field is not what the table above says; the message names the field | fix the website's code; this is never the person's fault |
| 400 | `wrong_identity` | the request carries `id_token` while the Admin Center expects `person`, or the other way round | send what the Admin Center expects, or ask its administrator which way was chosen |
| 401 | `token_...` | (Firebase) the ID token was not accepted (`token_expired`, `token_bad_signature`, `token_wrong_project`, ...) | get a fresh ID token; if it repeats, the Firebase project in the Admin Center's settings is not the website's |
| 403 | `phone_required`, `email_required` | the person has not verified what the Admin Center asks for | send them to verify it |
| 403 | `sign_in_again` | the sign-in is older than allowed for this call | re-authenticate, retry |
| 403 | `account_disabled` | an administrator disabled the account | show the message |
| 403 | `server_only` | the request came with an `Origin` header | call from the server, not from a page |
| 429 | `throttled` | too many requests, or too many refusals | wait a few minutes |
| 503 | `off` | the website connection is switched off in the Admin Center | show "try again later" |
| 503 | `keys_unavailable`, `not_configured` | (Firebase) the Admin Center cannot check sign-ins right now | show "try again later"; nobody is refused for it |

## Rules for the website

* Call the API from the server only. No key, secret or licence database address in a page.
* Never write to the licence database and do not ask for a change of its rules: issuing, changing
  and reading licences is the Admin Center's job.
* With the website's own sign-in: send `person` only for the person signed in on that request, with
  the times the website really recorded. A phone number counts only when the website verified it.
  Keep the key on the server and limited to its address: it stands for every person.
* With Firebase: take the ID token from the browser for each call (they last an hour); do not store
  ID tokens.
* Show a full key only on the page that asked for it with `reveal`. Do not put a key in a URL, in a
  log, in an e-mail or in analytics. In lists show `key_hint`.
* Do not keep copies of keys in the website's own database. Ask again when the page is opened.
* The phone number comes from what was verified: `person` (the website's own check) or the
  Firebase token. Never pass on a number typed into a form that was not verified.
* A person sees only their own account. Never pass an account ID or a licence hash that came from
  a URL: a request is always about the person signed in on it, and a licence must be theirs.

## Developing on one PC, without Google and without the real database

```powershell
python tests\trial.py --port 8791 --vouch --site-file C:\path\to\site-trial.json
```

starts a complete Admin Center with a stand-in database, opens the website connection with the
website vouching for people (`--vouch`), and writes what the website needs:

```json
{"base": "http://127.0.0.1:8791", "prefix": "/site/v1/", "key_id": "sk-...", "secret": "...",
 "identity": "website"}
```

Three sample people exist already, as the website would describe them: `trial-1001`
(`+919800000001`) has a Free Edition licence on one device, `trial-1002` (`+919800000002`) has an
account without a licence, and one request with a malformed phone number was refused.

Without `--vouch` the trial checks Firebase sign-ins instead, against a stand-in for Firebase on
this PC, and the file also has `"project_id"`, `"public_keys"` and `"mint"`. `mint` hands out test
sign-ins, so the server-side part can be built and tested before the real Firebase project is
involved:

```
GET http://127.0.0.1:8801/mint?phone=%2B919800000050&email=a@example.com&verified=1&ago=0
-> {"id_token": "...", "project_id": "spectranox-trial"}
```

`ago` is how many seconds ago the person signed in (use `7200` to see `sign_in_again`). A token
from `mint` is worth nothing against the real project. Everything is deleted when the script stops.

The trial's console is at the same address (the sign-in is printed when it starts): Users shows the
accounts the website made, Audit log every call, Security events the refusals.

## Going live: what the owner does

1. Admin Center, Website: choose who proves the person (the website's own sign-in, or Firebase and
   its project ID), what must be verified, decide about the Free Edition licence, switch it on.
2. "Create a key" there, give the key ID and the secret to the website's server configuration (the
   secret is shown once), and under Addresses limit the key to the website server's address.
3. The Admin Center needs an https address the website's server can reach.
4. Only with Firebase: the Admin Center must reach `https://www.googleapis.com` (Google's public
   keys, about once an hour), and in the Firebase console phone sign-in is enabled with the
   website's domain under "Authorized domains" (pay-as-you-go plan, billed per SMS).

## Not in this version

* Buying or upgrading an edition (no payment is connected).
* Blocking a device from the account page (an administrator does it; removing one is `device-remove`).
* Changing the e-mail address or the phone number of an account here (it follows what the website or
  Firebase verified, at the next sign-in).
