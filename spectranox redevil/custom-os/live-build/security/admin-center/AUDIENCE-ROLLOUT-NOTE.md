# Plans, offers, banners and notices for groups: what still has to change outside this folder

The Admin Center now keeps the plans, the offers, the banners, the notices for some people, and
the groups they are for. It answers one question for the website: "what does this computer get?"
(`for-device`, described in `SITE-API.md`). Nothing of it reaches a computer until the website
passes that answer on and the OS shows it. **Today: no banner, no notice for a group or a person,
and no price or plan changed on the Plans page reaches anybody.** Notices for everyone work as before.

## 1. The website (spectranox.in): files `api/security-os.php`, `api/_licence_orders.php`

1. **Editions answer** (`GET ?editions=1`). Read `device` (keep only `^[0-9a-f]{24}$`) and
   `licence` (keep only `^[0-9a-f]{32}$`) from the query, then make one call:

   ```php
   [$status, $got] = lic_call($pdo, 'for-device', array_filter(['device' => $device, 'licence' => $licence]));
   ```

   With status 200 answer `{"editions": $got['editions'], "notices": $got['notices'],
   "banners": $got['banners'], "today": $got['today']}`, each part unchanged. An edition that is
   not in `editions` is hidden from that computer: do not add it back from the website's own table.
2. **If the call fails**, answer as today (the website's own editions, no offer) with
   `"notices": []` and `"banners": []`. Never fail the whole answer because of it.
3. **No shared cache.** The answer depends on the computer: `Cache-Control: no-store, private`.
4. **Prices: one place.** `lo_editions()` takes `price_paise`, `months`, `lines` (as `extras`),
   `for_sale` and the order from the call `plans` (with `{}`) instead of the columns of
   `licence_edition`; the price fields of "Licence orders, Editions" on the website become
   read-only with a line "Prices are set in the Admin Center, Plans". Until this is done, set the
   same prices in both places (today: Security Edition Rs 7,499, Ultimate Security Edition Rs 16,499).
5. **What a buyer pays** (`quote`, `order`): call `offer-check` without `prices`, with `person` as
   in the other calls, also when the link named no offer (send `"offer": ""`). Charge `price_paise`
   of the answer; `list_paise` is that buyer's normal price (a price of their own included).
   Refuse the order when the edition is not in `plans` for that `person`.
6. **Signed-in pages** (`overview`, `checkout`): the same `for-device` call with `person`, so a
   person sees their own price, offer, banners and notices on the website too.
7. **The website's own licence engine** (`_licence_engine.php`, used when the website is not
   connected to the Admin Center) knows none of this: there, send `"notices": []`,
   `"banners": []` and the editions as today.

## 2. The OS: what it receives

The editions request gains two query fields and the answer two lists. Request:
`GET https://spectranox.in/api/security-os.php?editions=1&device=<24 hex>&licence=<32 hex, when activated>`.

### `banners` (a list, at most 6, most specific first)

```json
{"id": "b-1a2b3c4d5e6f",
 "title": "New Year offer",
 "text": "Security Edition for Rs 4,999 until 5 January.",
 "style": "offer",
 "places": ["plans", "desktop"],
 "ends": "2027-01-05",
 "scope": "all",
 "button": {"label": "See the plans", "target": "edition", "edition": "security"}}
```

| Field | Always there | Values and limits |
|---|---|---|
| `id` | yes | `b-` and 12 hex digits; use it to remember "closed by the user" |
| `title` | yes | plain text, 1 to 60 characters, one line |
| `text` | yes | plain text, 1 to 140 characters, one line |
| `style` | yes | `info`, `offer` or `warning` |
| `places` | yes | one or more of `plans` (plans screen), `licence` (licence screen), `desktop` (desktop notice area) |
| `ends` | no | last day, `YYYY-MM-DD`, a day in India; left out when there is none |
| `scope` | yes | `all`, `group` or `user` (who it was made for; only for wording such as "For you") |
| `button` | no | left out when the banner has no button |
| `button.label` | with `button` | plain text, 1 to 24 characters |
| `button.target` | with `button` | `plans` (open the plans screen), `edition` (open the purchase of `button.edition`), `notices` (open the notices). Nothing else: ignore a button with any other target |
| `button.edition` | only with `target` `edition` | an edition id (`student`, `security`, `enterprise`) |

Rules for the OS: show text as text (never as markup); there is never an address in a banner, and
the OS must not make one from it; a banner that is no longer in the answer is no longer shown; a
banner whose `places` does not name a screen is not shown on that screen.

### `notices` (a list, at most 20, the newest first): only notices for some groups or one person

```json
{"id": "tn-1a2b3c4d5e6f",
 "title": "Thank you for buying early",
 "body": "As an early buyer you get the next model first. Open Settings, AI.",
 "severity": "info",
 "created": "2026-12-28T06:30:00Z",
 "expires": "2027-01-10T18:30:00Z",
 "popup": true,
 "url": "https://spectranox.in/help",
 "url_label": "Read more",
 "scope": "group"}
```

| Field | Always there | Values and limits |
|---|---|---|
| `id` | yes | `tn-` and 12 hex digits; never the same as the id of a notice for everyone (`n-...`) |
| `title` | yes | plain text, 1 to 120 characters |
| `body` | yes | plain text, 1 to 2,000 characters |
| `severity` | yes | `info`, `warning` or `critical` |
| `created` | yes | UTC time, `YYYY-MM-DDTHH:MM:SSZ` |
| `expires` | no | UTC time: the end of the last day in India; left out when there is none |
| `popup` | yes | `true`: show a pop-up once; `false`: only list it |
| `url`, `url_label` | no | an `https://` address (at most 500 characters) and its button text (at most 60). Show the button only when the host is in the signed `trusted_link_hosts`, as for every other notice |
| `scope` | yes | `group` or `user` |

These have the same fields as the notices the OS already reads from the licence database, so the
same window can show them: merge the two lists by `id`. A notice that is no longer in the answer
was taken back or has ended: remove it. They arrive when the OS asks the website (not within
seconds): ask at start, when the plans or notices screen opens, and about once an hour.

### `editions`: three things are new

Each edition may carry `months` (what one payment covers, `0`: no end), `lines` (at most 8 lines of
at most 80 characters) and `order`; `offer.scope` can also be `"group"`; and an edition can be
missing because it is hidden from that computer. The offer itself is unchanged.

## 3. What the owner decides

* Notices for a group or one person can be posted by every role that may post a notice (helpdesk
  included), without the password again, like a notice for everyone. Groups, banners, plans and
  offers need a super administrator and the password again. Say so if notices should be as strict.
* An offer or a price of their own is charged only to a signed-in buyer whose account owns the
  licence (or is in the group). A person whose licence is not tied to their website account sees
  the offer on the computer but pays the normal price until the licence is tied to the account.
