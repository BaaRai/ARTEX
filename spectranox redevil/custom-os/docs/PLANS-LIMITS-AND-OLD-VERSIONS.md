# Plans, edition limits and old versions: contract (23 December 2026)

## What the owner asked for (23 December 2026, their words, shortened)

"implement difference in features like free is local only upto 8B, Security edition local upto 32B and Online 1M
and ultimate edition 10M; student free edition only scan allowed target, security scan your own upto 10 websites a
month, ultimate unlimited; all these features list can be added from admin panel and price can be set from admin
panel; based on price set user will redirect to payment page; security edition is 7499 and enterprise edition is
16499 per year; also implement coupon codes; features and its plans should be displayed in the OS too [...] a
features page in website and load it in PC so dynamically it loads and user can make payments and purchase in website
itself by opening it in browser; if an old version is marked deprecated, users with the old version can only update
but cannot use the OS; after update they can use."

Owner's answers to questions, same day:
- Online allowance: **tokens per month** (Security 1M, Ultimate 10M), unused tokens do not carry over.
- The ₹16,499 plan keeps the name **Ultimate Security Edition** (id `enterprise`).
- Own websites: **no proof of ownership** ("trust the user"); the monthly limit still applies.

## Already built: do not build again

- **The website** (`D:\newprojects\spectranoxs-7-8-26`, owned by the session "Spectranox website"; never edit it from
  here) sells the plans: public plans with live prices, a buy page with coupons, payment by UPI QR code and a screenshot
  that the team approves, a website admin for prices, limits, feature lines and coupons (`EditionsAdmin.jsx`), and it
  writes each licence straight into the Firebase licence database (`spectranox-api/api/_licence_engine.php`):
  `licenses/<hash>` = `edition`, `max_devices`, `max_tier` (from `model_b`), `features.ai.cloud/byo` (false when the
  plan has no online tokens), `policy` (allowlist: the Free practice targets, or the person's own websites, counted
  per calendar month on the website), `credits {balance, granted, used, updated}` with 1,000 credits per million tokens.
- **The OS** already caps model sizes per edition, merges scan policy layers (global, edition, group, licence,
  device), meters Spectranox Cloud in credits in the gateway, shows a warning for `min_version`, installs signed update
  bundles and mandatory releases, and opens web pages in the browser (`open_url`).

## The contract

### 1. Sizes and edition defaults (done, 23 December)

- New size `32b` (`TIER_IDS` and `DEFAULTS["tiers"]` in `llm/spectranox_control.py`, and
  `live-build/security/control.json`): params 32, file 19,900 MB, VRAM 22,500 MB, RAM 21,500 MB (a 32B model at
  Q4_K_M, such as Qwen2.5-32B-Instruct, is a 19.85 GB file).
- Edition defaults: Free (`student`) `max_tier` `8b`, `ai.cloud` false, `ai.byo` false; Security `32b`;
  Ultimate `92b`. The website's licence records say the same per licence.
- Every other list of sizes must learn `32b` (gateway, Admin Center, admin panel, tests). The website's own list
  (`LE_TIERS`) belongs to the website session.

### 2. Website addresses (done, 23 December)

`endpoints()` in `llm/spectranox_control.py` now also gives, overridable by the signed `endpoints`:
- `plans_url` = the licence page (`https://spectranox.in/securityos/license`),
- `plans_api` = `https://spectranox.in/api/security-os.php?editions=1` (public JSON: `{success, enabled, editions:[
  {id, label, rank, max_devices, max_tier, free, price_paise, for_sale, ...lo_offer fields}]}`),
- `buy_page` = `https://spectranox.in/portal/security-os/buy/` (the edition id is appended).

### 3. Online tokens per month

- Licence record: `credits.monthly` (integer, credits given each calendar month, UTC) and `credits.month`
  (`"YYYY-MM"` of the allowance now in `balance`). No `monthly` = the old single balance, unchanged.
- Gateway: when it checks or charges a licence whose `credits.monthly` > 0 and whose `credits.month` is not the
  current UTC month, it first sets `balance = monthly`, `used = 0`, `month = now`, in the same conditional write as the
  charge, so two requests at the turn of the month cannot both reset.
- Device: `entitlements.credits` gains `monthly`, `month` and `renews` (first day of the next month, `YYYY-MM-DD`)
  when `monthly` is set, and a balance from an older month counts as `monthly` (the gateway will reset it at the next use).
- The website writes `credits.monthly` = tokens_m x 1000 when it issues a licence or changes a plan (done by the
  website session on 23 December, not uploaded yet). Its details: `le_issue` writes `{balance, granted, used, updated,
  monthly, month}` for editions with online tokens (Free gets neither `monthly` nor `month`); a change of edition sets
  the new `monthly` (removed for Free), adds the difference to balance and granted within the same month, and refills
  in full when the record still holds an older month; "also change licences already given out" writes only
  `credits/monthly`, so a record can have `monthly` and **no `month`**: the gateway and the device treat a missing
  `month` as "not the current month" and refill it at the next use. The website never resets at the turn of a month.
- Older OS versions do not know `32b`: they fall back to the edition's default (24b in the old code), so a Security
  buyer on an older OS gets 24B until the device updates, unless a signed `tiers` table that includes `32b` is
  published. Ship the new OS version (or that signed table) before or with the new website.

### 4. Old versions: update before use

Signed config keys (published by the Admin Center with `config set`, verified like every signed document):
- `min_version` (exists): versions below it are unsupported.
- `deprecated_versions` (new): a list of exact version strings, at most 200, each `^[0-9][0-9A-Za-z.+-]{0,39}$`.
- `version_grace_minutes` (new): 0 to 1440, default 15: how long a session that is already running may go on after
  the device first learns that its version is unsupported, so the user can save their work.

Device (`llm/spectranox_control.py`, `llm/spectranox_update.py`, `llm/spectranox-control.py`):
- `entitlements.version` = `{"current", "supported", "reason" ("" | "below_minimum" | "deprecated"),
  "required" (min_version or ""), "grace_minutes"}`; `min_version_ok` stays (= `supported`).
- `/var/lib/spectranox/control/version.json` = the last verified answer `{current, supported, reason, required,
  grace_minutes, checked, since, deadline}`; `since` = when this device first saw its version unsupported, `deadline`
  = since + grace. It survives a restart (persistent installs), and is rewritten as soon as the version is supported.
- CLI: `spectranox-control version-status [--refresh] [--json]`: `--refresh` fetches and verifies the signed config
  itself (for the boot gate, which runs before the control service); exit 0 = supported, 3 = unsupported, 2 = not known
  (no verified config and no network).
- `spectranox-update apply` installs a signed bundle while the version is unsupported even when automatic updates are
  off and whatever the licence state, because security fixes must reach everyone.
- Boot: `spectranox-activate-screen` (`live-build/scripts/apply-guard.sh`) runs `version-status --refresh` first; on
  exit 3 it starts `spectranox-activation.py` in a new `update` mode before any licence page: Wi-Fi, "Update now",
  progress, retry, and nothing else; it ends only when `version-status` says supported. On a live boot without
  persistence it says that an update lasts until shutdown and gives the download page (`verify_url`).
- Running session: the critical "Update required" notice (exists) appears at once; after `deadline` a full-screen
  window that cannot be closed covers the desktop with the same choices as the boot screen, until supported.
- Gateway: refuses requests whose `X-Spectranox-Version` is unsupported by the same keys, with a plain message.

### 5. Plans page in the OS

Settings gets a "Plans" page next to License: it loads `plans_api` in the background (10 s timeout), shows every listed
edition (name, price per year from `price_paise`, devices, largest AI model, online tokens a month, what may be scanned,
the website's own feature lines; the website words the token line "Online AI, 1M tokens a month" from
`plan.tokens_m`), marks the current plan, and each button opens `buy_page + <id>` in the browser (the buy page asks
for a sign-in and comes back to the same edition). The Free edition has no buy page (the website answers 404): where
a Free card needs a button, it opens `plans_url`. Both addresses answer on spectranox.in only after the owner uploads
the new website.
Offline or on an error: a plain message and a button that opens `plans_url`. Credits on the License page show the
monthly allowance ("820 of 1,000 credits left this month, renews on 1 January").

### 6. Admin Center

Guardrails, next to the minimum version: "Old versions that must update" (`deprecated_versions`) and "Time to save work
before an old version locks (minutes)" (`version_grace_minutes`), published with the signing note like `min_version`.
The vendor console (`live-build/security/spectranox-admin.py`) validates both keys and knows the `32b` size.

## State on 24 December 2026, about 00:45 (read before resuming)

- The work was paused on 23 December at 18:45 for the owner's class. The parts that had been written (section 1 and
  2 in `llm/spectranox_control.py` and `live-build/security/control.json`, half of section 6 in
  `live-build/security/spectranox-admin.py`) were taken out of the project folder again and parked in
  `reports/plans-and-version-gate-2026-12-23/wip/` (see its README). Everything else is not written yet.
- Owner, 24 December: no ISO is built until they say version one is done; development and testing continue in test
  machines that show the project folder as it is. So put work into the project folder only when its tests pass.
- Owner, 24 December: no error a user sees may show internals (exception text, paths, server addresses, raw replies).
  The main session is changing error texts in most device files (`llm/spectranox_control.py`, `spectranox_update.py`,
  `spectranox_guard.py`, `spectranox_ai_settings.py`, `spectranox_models.py`, the Settings app, the licence screen, the
  notifier, `apply-guard.sh`, ...); the convention is in `docs/ERROR-MESSAGES.md`. Resume by merging onto those files
  as they are then, following that convention; never copy a parked version over a current file.

## Rules for everyone working on this

- The OS folder has no git history. Before the first change to a file, copy it to
  `reports/plans-and-version-gate-2026-12-23/backup/<same relative path>` unless a copy is already there.
- Files are LF (`newline="\n"` when Python writes them). No commits, no bakes, no ISO changes.
- Never touch the real Firebase database or publish anything; tests use `mock-rtdb.py` and the test harnesses.
- Words a user reads are plain everyday English.
- Run the tests of every file you change, in the builder container when they need Linux
  (`MSYS_NO_PATHCONV=1 docker exec spectranox-kali-builder ...`; `/workspace/llm` and `/workspace/live-build` are
  read-only there, so write scratch files under the container's `/tmp`).

## Plans view, built 24 December 2026

The owner, 24 December: the license screen (and Settings) show every plan, whatever plan the computer has: Free,
Security and Ultimate with their prices and what each includes, read from the website every time, so a price changed
on the server shows here at the next refresh; one button per plan (upgrade, downgrade or get) opens the website.
Only this view was built. Of the contract above it uses sections 2 and 5; sections 1, 3, 4 and 6 are still not built.

**The three addresses** (`endpoints()` in `llm/spectranox_control.py`; section 2 is now really in the file):
`plans_url` (the plans page, the guard's `license_url`), `plans_api` (the public list of plans) and `buy_page` (the id
of the plan is put at its end). The baked config and the signed `endpoints` can move each of them, but only to https
on `spectranox.in` (or a name under it) or on a host the **signed** config names in `trusted_link_hosts`; an address
that does not pass is left out, the address before it stays, and one line `plans_address_refused` goes to the root-only
log. For tests, http or https to `127.0.0.1`, `localhost` and `10.0.2.2` pass as well, and the environment variable
`SPECTRANOX_PLANS_API` moves `plans_api` (never the other two) when it names one of those three hosts.
`buy_page` has one more rule (`plans_buy_page_ok`): it must name a page of the host and hold no `?` and no `#`. An
address that is only a host (`https://spectranox.in`, with or without the last `/`) is refused like any other bad
address, because the id of a plan is written at its end.

**The address that sells one plan** is built by `buy_address(buy_page, id)` in the library, never by putting two
texts together: the id becomes exactly one piece of the path and may hold only letters, digits, `-` and `_` (at most
40); a `buy_page` without a path gets `/`, one that does not end in `/` gets one. So `https://spectranox.in` and the id
`fo` give `https://spectranox.in/fo`, not the other site `spectranox.info`. When the address cannot be built this way
(another shape of id, a `?` or `#` in `buy_page`, an address that may not be opened) the button opens `plans_url`.

**The library** `llm/spectranox_plans.py` (standard library only, no GTK; it belongs beside the other libraries in
`/usr/local/lib/spectranox/`). Both screens use it and nothing else for the plans:

- `REFRESH_SECONDS = 60`: how often an open screen asks again.
- `fetch(endpoints=None, timeout=10.0, opener=None)` -> `{"ok", "code", "reason", "plans", "fetched"}`. It waits for
  the network, so a screen calls it from a background thread. It never raises. Since 2026-12-26 the request carries one thing
  about the computer: its anonymous device id (`device=`, the id the license check already sends), so that the website
  can show an offer made for that one user. Nothing else (no key, no cookie; the same `User-Agent: Spectranox` from
  every computer).
  https only (plain http only to the three test hosts), no redirect to another address, at most 256 KiB are read.
- **`fetch` is back after at most 2 x `timeout`** (20 seconds with the default), whatever the server does: headers
  that come one byte at a time, a body that trickles, redirects, a slow start of the secure connection. `timeout` is
  the longest wait for one step; the request runs in a worker thread, and when the whole time is over `fetch` shuts
  the worker's connections (which wakes it, so it ends by itself) and answers `offline`. Nothing is left behind when a
  screen asks every 60 seconds: no thread, no open connection. Only a request that waits where it cannot be woken (a
  host name that does not resolve) is left to end by itself; while `MAX_WAITING` (3) of those have not ended, `fetch`
  starts no further one and answers `offline` at once. `waiting()` tells how many there are.
- `plans` is sorted by rank, at most 6. One plan: `{"id", "label", "rank", "free", "for_sale", "price_text",
  "per_text", "lines": [{"kind", "text"}]}`; `price_text` is "Free", "₹7,499" (grouped the Indian way, paise shown
  only when there are some) or "Price on request"; `per_text` is "", "a year", "a month" or "for N months"; at most 12
  lines of at most 120 characters, `kind` one of computers, model, online, offline, scan, more.
- `cards(plans, current_id, endpoints=None, licensed=True, usable=True)` -> one card per plan: `{"id", "label",
  "price_text", "per_text", "lines", "current", "action", "button", "url", "emphasis"}`. `action` / `button`: current /
  "Your plan", upgrade / "Upgrade", downgrade / "Downgrade", get / "Get this plan", renew / "Renew". The plan in use
  has `url` "" (its button is not active). Without a license (`licensed=False`, or an id the website does not list)
  every card is "Get this plan". A plan that is for sale opens its own page (`buy_address`, above), every other plan
  (the Free one, one with no price) opens `plans_url`. `url` can also be "" when no address may be opened: such a
  button is not active either.
- **Renew.** `licensed=True, usable=False` says: the license is there, but it has run out or was taken back. The plan
  of that license then gets `action` "renew", the button "Renew" and `current` True, and its button is active: it
  opens the page that sells this plan (`plans_url` when the plan is not for sale). The other cards stay Upgrade and
  Downgrade. Both screens use this, so a person whose license ended can get the same plan again.
- **`emphasis`** is True for at most one card, the one a screen draws as the main choice (filled button). With
  `usable=False` it is the plan to renew. Otherwise it is the next plan above the one in use (the nearest rank above,
  not the dearest); when the highest plan is in use no card has it. Without a license, or with a plan the website does
  not list, it is the lowest plan that is for sale (none when nothing is for sale). A "Downgrade" card and the "Your
  plan" card never have it.
- Every line of a card keeps its `kind`. Kind `offline` ("Works on your computer only, no online AI") is a limit, not
  something the plan gives: screens draw it with a neutral dot, never with a check mark.

| Code | The sentence (`REASONS`) | When |
|---|---|---|
| `ok` | (none) | the plans were read |
| `offline` | The plans could not be loaded. Check the internet connection and try again. | nothing answered, or no complete answer within 2 x `timeout` |
| `server_problem` | The plans could not be loaded right now. Nothing is wrong with your computer. Try again later, or see the plans on the Spectranox website. | the address answered, but not with a list of plans: an error of the server other than 404, a web page, text that is not JSON or not of the expected shape, more than 256 KiB, a redirect to another address, no plan that can be shown |
| `not_available` | The plans cannot be shown here yet. You can see them on the Spectranox website. | the address answers 404 (decided: this is what `spectranox.in` does until the new website is uploaded, so the sentence must be true for that state), the website says `"enabled": false`, the list is empty, or the computer has no usable address for the plans |

Where a screen shows one of these sentences it also gives a button that opens `plans_url`. The detail of every fault
(the address, the status, the first bytes of the reply) goes to the root-only log as part `plans`
(`docs/ERROR-MESSAGES.md`).

**Nothing the website sends is trusted as text.** Every name and line is cleaned: Latin letters (a to z, also with
an accent), the digits 0 to 9, spaces, common punctuation (`. , : ; ! ? ' " ( ) / + - % * #`) and the rupee sign stay;
control characters, characters that are not seen and text direction marks go; any other sign or picture becomes a
space; "&" becomes "and"; a text never holds `<`, `>` or `&`, so it is safe in a label as it is. A line is left out
whole when it holds:

- markup;
- an address (a web address, a host name, a mail address, an IP address), also one written to slip through: `evil .
  com`, `evil,com`, `evil. com`, `evil dot com`, or with a dot of another script;
- a letter or digit of another script (Cyrillic or Greek letters that look like Latin ones, Hebrew and Arabic, which
  turn the reading direction of the line, Devanagari, Chinese, a dotless i). The website words the plans in English;
  a line in another language is not shown until this rule is widened on purpose;
- 8 or more digits in a row, also in groups with spaces, dashes, dots or brackets between them (a phone number, an
  account number, a payment handle). Prices do not come from the lines, and numbers such as "1000000 tokens" stay.

Ordinary lines stay as they are: every line `lo_offer` can word, "Priority support", "50% off this month", "Team /
Classroom (new)", "Security Edition: 50% off!", "Ultimate #1 Edition" (tested). A plan whose name is left out by
these rules, or that has no usable id (`[a-z0-9][a-z0-9_-]{0,39}`) or rank (0 to 1000), is left out. A price
that is not a whole number of paise between 1 and 1,00,00,000 rupees shows as "Price on request" and the plan's button
opens the plans page, not a buy page. A plan the OS does not know (a new id) is shown by its name and rank like any
other.

**The stand-in server** `live-build/scripts/mock-plans-server.py PORT [--file plans.json] [--answer KIND]` answers
`GET /api/security-os.php?editions=1` on this computer with the three plans as the website words them today (Free;
Security Edition ₹7,499 a year; Ultimate Security Edition ₹16,499 a year; the lines as `lo_offer` builds them).
`--file` is read again at every request. `--answer` gives the faults: `not-found`, `error`, `slow` (nothing for
`--delay` seconds), `slow-headers` (the first lines of the answer one byte every `--drip` seconds), `slow-body` (the
first lines at once, then the plans one byte every `--drip` seconds), `huge`, `not-json`, `wrong-json`, `off`,
`empty`, `redirect`. The three slow kinds stop as soon as the asking side has gone. `--print` prints the built-in
answer as a start for a file.

How to try it:

```
python3 live-build/scripts/mock-plans-server.py --print > /tmp/plans.json
python3 live-build/scripts/mock-plans-server.py 8791 --file /tmp/plans.json
SPECTRANOX_PLANS_API='http://127.0.0.1:8791/api/security-os.php?editions=1' <the screen>
```

(from a test machine the host computer is `10.0.2.2`). Change `price_paise` in the file: the screen shows the new
price within a minute.

The tests (in the builder, `cd /workspace/llm`):
`python3 -m unittest test_spectranox_plans test_spectranox_control`. `test_spectranox_plans.py` runs every case of
`fetch` against the stand-in (a changed price, 404 with a web page, errors, no connection, redirects, an answer that
is too large, hostile texts, odd prices, unknown plans, what the request carries); the time limit (class `Deadline`:
the three slow kinds, a slow start of a secure connection, 20 slow answers in a row with the threads and open
connections counted before and after, requests that cannot be woken); the cleaning rules; and `cards` for every
edition, for no license, an unknown plan, the highest plan and a license that ran out (Renew, `emphasis`, the kind of
each line, the buy address). The tests of `endpoints()` are in `test_spectranox_control.py` (class `Rebuild`).
No test asks the real website.

Still open: `live-build/scripts/apply-control.sh` and `verify-iso.sh` name the library now, but no image has been
built with it yet, so an installed system has it only after the next build. `plans_api` and `buy_page` answer on
`spectranox.in` only after the owner uploads the new website; until then the view shows the `not_available` sentence
and the button to the website. The time limit and the cleaning rules were tried against the stand-in only, not
against the real website.
