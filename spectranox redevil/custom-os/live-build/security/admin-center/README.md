# Spectranox Admin Center

The super admin website of Spectranox Security OS. One place to control licences and editions,
the people and devices behind them, what every device may do (guardrails), what costs credits,
what users are told (notices), the door the product's website registers people through, security
alerts from the whole estate, and who did what on the console itself.

It is a small Python server (standard library only) with a build-less web interface. It runs on
the vendor's side next to the vendor console (`../spectranox-admin.py`) and uses it for
everything that touches the licence database and the signing key.

```
admin-center/
  server.py            start it; HTTP, security headers, static files
  acenter/             the application
    app.py             sessions, roles, the dispatcher every request passes through
    api.py api2.py     licences, devices, users, groups, guardrails, notices, audit, settings
    api3.py            appearance and each administrator's arrangement; security operations
    api4.py api5.py    the website connection (Website page); credit prices and their use (Credits)
    api8.py offers.py  offers: a lower price for an edition for some days (Offers page), and their rules
    audience.py        who something is for: everyone, groups (made by hand or worked out), one person
    api9.py            the Audiences, Banners and Plans pages
    banners.py notices.py plans.py   banners; notices for groups or one person; what each edition is sold as
    accounts.py        user accounts and password recovery (what devices call)
    device_api.py      the six calls a device may make without an administrator
    credits.py         what costs credits, and charging a licence for one use
    site.py site_api.py  the website's door (/site/v1/): who may call, who the person is, the calls
    idtoken.py         checking a Firebase sign-in against Google's keys, without a library
    soc.py             security events, detection rules, alerts, SIEM connectors
    prefs.py           what may be personalised, and its checks
    layers.py          the five guardrail levels and their merged result
    store.py audit.py  the console's own SQLite database and the hash-chained audit log
  web/                 the interface (plain ES modules and CSS, nothing to build)
  tests/               tests, the trial, the device lab, the picture tools
```

## Try it on this PC

```powershell
python tests\trial.py --port 8771
```

It prints an address and a sign-in. Everything is a stand-in: an in-process licence database, a
throwaway signing key, sample organisations, licences, devices, users, device reports, edition
rules, prices and uses of credits, and people who registered on the website. Nothing touches the
real database or key, and all of it is deleted when the script stops. `--site-file FILE` writes
what a website under development needs to call the trial; `--vouch` makes the trial work like a
website that verifies phone numbers itself (see `SITE-API.md`).

## Run it for real

```powershell
python server.py --data D:\SpectranoxOS-Admin --keydir C:\SpectranoxOS-Build\keys
```

| Option | Meaning |
|---|---|
| `--data DIR` | the console's own database: administrators, users, audit log, alerts (keep it backed up, never in the repository) |
| `--keydir DIR` | where `guard-private.pem`, the licence ledger and, for live mode, `service-account.json` are; also `bunny.json` for files (below) |
| `--listen HOST:PORT` | default `127.0.0.1:8770`; any other host needs `--tls-cert/--tls-key` or `--behind-proxy` |
| `--public-url URL` | the address people and devices reach it under (used in links sent to a SIEM) |
| `--mfa required\|optional` | one-time codes for administrators; required by default |
| `--export DIR` | no network: changes are written as import files |

The first start prints a set-up code; the first account made with it is a super administrator.

**Modes.** `live` with a service-account key in the key folder; `test` against a loopback
database; `export` when there is no key (changes become import files, devices are not visible);
`readonly` when the database cannot be written. The mode is shown in the top bar.

**Files and profile pictures** are kept on the Bunny CDN, in the same storage as Skills Uprise but
in a folder of the console's own. Put `bunny.json` in the key folder (a secret: never in the
repository or an OS image):

```json
{"storage_zone": "<zone>", "storage_key": "<storage access key>", "storage_host": "storage.bunnycdn.com",
 "folder": "spectranox/admin-center"}
```

The console talks to Bunny's Storage API itself and shows a picture only to a signed-in
administrator (from its own address, never a public CDN link). Without the file nothing is
uploaded and nothing is kept on this server instead; Settings shows which it is. Every
administrator sets their own picture under My account; a role that may change users sets a user's
on their page, and the user sets their own on the website (the `picture` call of `SITE-API.md`).

**Going live** needs four things that only the owner can provide:

1. a service-account key for the licence database (`service-account.json` in the key folder);
2. a public HTTPS address for this server (a reverse proxy with a certificate, then
   `--behind-proxy --public-url https://...`);
3. that address published to devices: Settings, "Addresses devices use", account service
   (it travels inside the signed configuration, so a device accepts it only from the vendor);
4. an e-mail and/or SMS provider under Settings, "Sending codes to users". Until then a user
   who forgot the system password needs a recovery code from the helpdesk.

## Who may do what

| Role | In short |
|---|---|
| Super administrator | everything, including administrators, signed global configuration, plans, prices, offers, banners and audiences, settings |
| Licence administrator | licences, credits, users, organisations; no guardrails, no administrators |
| Policy administrator | guardrails at every level, detection rules, SIEM connectors, alert handling |
| Helpdesk | look-ups, block/unblock, suspend/resume, recovery codes, alert handling, notices |
| Auditor | read everything, including the audit log |

The exact permissions are in `acenter/security.py` and on the Roles page. Revealing a licence
key, making a licence an OS administrator, publishing signed configuration, managing administrators and adding or changing a SIEM
connector ask for the password (and the one-time code) again; the confirmation lasts ten minutes.

## OS administrator

A super administrator can make one licence an **OS administrator** (the licence's page): whoever uses
the OS with it may open AI Studio, train and change the AI, and edit menus and widgets. It is the
field `role` of the licence record (`"admin"` or `"super_admin"`; anything else, or none, is an
ordinary user), the same field the website writes when the role of an account changes. It asks for
the password again and is in the audit log (`license.os_admin`). A device learns it at its next
licence check, and a licence that does not work gives no rights whatever its role says.

Set or taken away here, it is marked as done by hand (`role_by`: `"admin_center"`, written together with
the role), so the website leaves it alone until the role of the account changes or the account is
disabled. Without that mark the website puts back what follows from the owner's account within hours.

The role stays through every other change of a licence (edition, dates, suspend, revoke and undo,
credits, guardrails). "Publish the ledger" leaves the role of a record that exists as the database has
it, because the website may have taken it away since; a record that was lost gets it back from the
ledger. On the command line: `spectranox-admin.py license os-admin KEY on|off`.

## Editions, and guardrails at five levels

There are three editions, shown as **Free Edition**, **Security Edition** and **Ultimate Security
Edition**. Their ids (`student`, `security`, `enterprise`) are what licence records, commands and
signed configuration use and never change; the names can (Guardrails, Editions, an edition's
page). An edition sets what its licences include (capabilities, largest model, devices per
licence) and can carry rules of its own.

What a device may scan and what its AI assistant may do is set at five levels, widest first:
all devices, its edition, a group, a licence, one device. For restrictions the strictest level
wins, so the Free Edition can be limited while the Ultimate Security Edition is left without
rules; for capabilities and configuration the most specific level does. Every page that shows a
result says which level each line comes from. An edition's rules are part of the signed
configuration (`editions.<id>.policy`, `.guardrails`, `.config`), so changing them asks for the
password and the signing key. The device computes the same result from the same data
(`llm/spectranox_control.py`, `llm/spectranox_policy.py`; tests in `llm/test_device_layers.py`
and `tests/test_console.py`, which runs the device's own modules on what this console wrote).

## Credits

Every licence has a balance of credits. On the Credits page an AI tool or a feature (the CTF
engine, a model download) can be given a price: for every edition, and differently for one
edition (0 there means "included in this edition"). Prices are part of the signed
configuration. When something with a price starts on a device, the device's control service
asks this server to charge the licence (`/device/v1/credits/spend`, with the licence proof);
the price is worked out here from this server's own copy, one use is charged once, a balance
never goes below nothing, and the use is listed on the Credits page and the licence's Credits
tab. The AI assistant asks before it runs a priced tool and says the price; a use the person
declines costs nothing. Spectranox Cloud is charged by use by the gateway, as before. A tool
somebody runs by hand in a terminal is not charged.

## Offers

On the Offers page a super administrator gives an edition a lower price for some days: for
everyone ("New Year offer": Security Edition for Rs 4,999 until 5 January), for some groups (see
Audiences below), or for one person (a device id, a licence or an account). An offer is running, coming up or ended; it can be changed
while it is not over and ended early with "End now". It is never deleted.

* **Normal prices** are on the same page. An offer must be lower than the normal price of its
  edition, and is held back by itself when it no longer is.
* **Who may:** changing prices and offers needs "publish signed configuration" (the permission
  credit prices need) and the password again; every role that sees licences may look. Every
  change is in the audit log (`offers.prices`, `offers.create`, `offers.change`, `offers.end`),
  and so is every order that got an offer price (`site.offer.used`).
* **What the plans screens of the OS get:** per edition at most one
  `"offer": {"id", "label", "price_paise", "ends"?, "scope": "all" | "group" | "user"}`. The person's own
  offer wins, then one for a group they are in, then the one for everyone; an offer that is over or has not started is never sent.
  A day is a day in India.
* **What somebody pays** is decided here (`offers.py`, `check()`), never taken from a page or a
  link: the offer must exist, be for that edition, hold today and be for that buyer.
* The website asks with the calls `offers` and `offer-check` (`SITE-API.md`); a website that
  keeps its own price list takes the file from "File for the website" (`GET /api/offers/export`).
  Offers are kept in the console's own database (table `offers`), not in the licence database and
  not in the signed configuration.
* The address the OS reads is a file of the website. What has to change there is in
  `OFFERS-SERVER-NOTE.md`; until then no offer reaches a device.

## Audiences, banners, plans, and notices for some

The owner's rule: plans, offers, notices and banners are controlled from here, for everyone, for
groups, or for one person.

* **Audiences** (`acenter/audience.py`). Who something is for is one of: everyone; some groups;
  one person (an account, a licence or a computer). Groups are made on the Audiences page and
  filled with accounts, licences and computers, or are worked out by the console: one per edition
  (somebody with two licences counts for the better one that has not ended), two by licence
  state (works now; has ended), and "No paid licence" (no licence, only the free edition, or a paid
  one that has ended). `Audiences.includes()` is the one place that answers "is this
  computer, licence or account in this audience?"; the most specific audience wins everywhere
  (one person, then a group, then everyone). A group can be removed only while nothing uses it.
* **Offers** can be for groups too (`"scope": "group"`); everything else about them is unchanged.
* **Banners** (`acenter/banners.py`, Banners page): a title (60 characters), a text (140), a look
  (information, offer, warning), where it shows (plans screen, licence screen, desktop), first and
  last day, an audience, and optionally a button that opens one of a fixed list (the plans, the
  purchase of one edition, the notices) and never an address. Running, coming up or ended; ended
  early with "End now"; never deleted.
* **Notices.** A notice for everyone, for whole editions or for one licence is written to the
  licence database exactly as before. A notice for some groups or one person (`acenter/notices.py`)
  is kept in the console's own database and reaches a computer through the website.
* **Plans** (`acenter/plans.py`, Plans page): per edition its name (the edition's own name in the
  signed configuration: one name), normal price, what one payment covers, the lines on its card,
  for sale or not, and its place; and for some groups or one person another price, or an edition
  hidden or shown. The normal price is the one list the Offers page shows as "Normal prices"
  (meta `edition_prices`): both pages change the same one.
* **One answer per computer**: the website calls `for-device` (`SITE-API.md`) and gets the editions
  with that computer's price and offer, its notices and its banners, already chosen for it and for
  today, and nothing about anybody else. `plans` gives the price list alone.
* **Who may:** looking needs "see licences". Groups, banners, plans and offers need "publish
  signed configuration" and the password again. A notice for some needs "post notices", like every
  notice. Every change, and every refused try, is in the audit log (`audience.*`, `banners.*`,
  `plans.change`, `plans.override.*`, `notice.post`, `notice.remove`).
* **Kept in** the console's own database: tables `audience_groups`, `audience_members`, `banners`,
  `targeted_notices`, `plan_overrides`, the column `offers.group_ids`, meta `edition_plans`.
* **Not on computers yet.** The website and the OS have to pass on and show what `for-device`
  answers: `AUDIENCE-ROLLOUT-NOTE.md` says what changes there and the exact fields the OS receives.

## The website

People can register on the product's website and see their licence key there; the OS then only
takes the key. The Website page opens that door: who proves the person (the website's own
sign-in, for example a WhatsApp code, or a Firebase sign-in checked here against Google's
keys), what must be verified, whether a Free Edition licence is given at registration, and the
keys the website's server signs its requests with. Once the website is connected, a device no
longer asks for an account after the licence (Website, "On the device"), and a person who forgot
the system password gets a recovery code on the website's account page. Everything the website
needs is in `SITE-API.md`.

## User accounts and password recovery

After the licence is verified, the licence screen asks the user for an e-mail address, a phone
number and a password ("Create your account"). The password becomes the system password; the
account is what resets it later.

* The password never leaves the device: it sends a verifier (PBKDF2-HMAC-SHA256, 210,000
  rounds, salted with the e-mail address); the server keeps scrypt over that.
* The device proves its licence with a token derived from the key (the key is never sent).
* Knowing somebody's e-mail address and phone number resets nothing: a reset needs a code that
  was **sent** to the account, or a recovery code an administrator issued (a user's or a
  device's page, "Recovery code"). Answers are the same whether details match or not, and every
  door is throttled.
* On the device: `spectranox-activation --account` (asked by the start-up gate on an activated
  machine that has no account yet), `spectranox-activation --recover` (the gate opens it when
  `spectranox-recover` is on the kernel command line), and the command `spectranox-account`.
* An account page never holds the desktop back: when the service cannot be reached or refuses,
  "Do this later" is offered and the question returns at the next start.

Device side: `llm/spectranox_account.py`, `llm/spectranox-account.py`,
`live-build/home-ui/spectranox-activation.py`, the gate in `live-build/scripts/apply-guard.sh`.

## Security operations

| Page | What it is |
|---|---|
| Security alerts | what the detection rules found; acknowledge, assign, note, close with a reason |
| Security events | everything the rules read: device reports and what happens on this console |
| Detection rules | switch a rule off, change its severity, its count and its time window |
| SIEM connectors | where alerts (and, if wanted, events) are forwarded |

Rules watch, among others: a failed integrity check on a device, a signed document a device
rejected, scans outside the permitted targets, revoked or unknown keys, failing updates,
refused administrator sign-ins, wrong licence proofs and wrong recovery codes, a new super
administrator, a licence on more devices than it allows, and a changed audit log.

Connectors: a webhook (JSON or an OCSF detection finding, optionally signed with
`X-Spectranox-Signature: sha256=HMAC(secret, "timestamp.body")`), Splunk HEC, syslog in CEF or
JSON over TLS, TCP or UDP (RFC 5424), and a Spectranox Shield SOC console (its
`api/siem_ingest.php`). Each alert is sent when it opens, when it grows, when somebody takes
it, and when it is closed or reopened; a server that is down gets it later (retries with
growing pauses, up to two days).

Every message about an alert says what happened in `change` (`opened`, `updated`,
`acknowledged`, `assigned`, `closed`, `reopened`); a closed one carries `closed_at` and
`resolution`, the words the administrator wrote when closing it. In CEF these are `cs4`
(change) and `cs5` (resolution); in OCSF the activity is Create, Update or Close and the
resolution is the finding's `comment`. The Shield console lists every message as an event of
its own, so a later message about the same alert has its own id (`<alert>-<change>-<time>`),
starts with "Update:", "Acknowledged:", "Closed:" or "Reopened:", and an acknowledged or closed
one is sent as INFO so that handling an alert does not count as a new critical event there.

What leaves the server: nothing until a connector is added. Tokens and signing secrets stay in
the data folder and are never shown again. Users' e-mail addresses and phone numbers are not
part of what is forwarded: a device is named by its ID and the name an administrator gave it.

Device reports are read from the licence database, so alerts from devices need live (or test)
mode; alerts about the console itself work in every mode.

## Graphs

The figures that change from day to day are drawn per day, in the administrator's own time zone
(a day runs from local midnight to midnight):

| Where | What is drawn | Beside it |
|---|---|---|
| Dashboard, figure tiles | a 30-day trend line under open alerts, active licences, devices, registered users and credits held, with what it adds up to | |
| Dashboard, Trends card | new security alerts by severity, devices added by edition, credits used by edition, new accounts by where they were made | |
| Security alerts | new alerts per day by severity | which rules raised them |
| Security events | events per day by severity | events by area (a click filters the list) |
| Credits, "Where credits went" | credits used per day by edition | what they were used on (credits and uses) |
| A licence, Credits tab | that licence's credits per day | what they were used on |
| Licences, Devices, Users, Website, Audit log | licences issued, devices added, new accounts, Free Edition licences claimed, recorded actions by outcome | |

* One **period control** (7, 30 or 90 days) in a card's header scopes everything in that card;
  each page keeps its own choice in the browser. The arrow button folds a graph away on that page.
* Beside each total: the change against the period just before ("4 more than the 30 days
  before"), green where more is better (devices, licences, accounts), red where more is worse
  (alerts, events), grey where it is neither (credits, actions). **Export** downloads the graph's
  numbers as a CSV file (one row per day).
* Point at (or tap) a day for its numbers; with the keyboard, Tab to the graph and use the arrow
  keys, Home and End (a screen reader hears each day). **Table** shows the same numbers as a table.
  A click on a part in the legend hides or shows it.
* Colours keep their meaning everywhere: red is critical or high (or failed), amber is medium (or
  refused), blue is routine; editions and other parts take the series colours in a fixed order,
  checked for colour-blind separation and contrast, with their own steps in dark mode.
* The numbers come from `GET /api/stats?figures=...&days=7|14|30|90&tz=<minutes east of UTC>`
  (`acenter/stats.py`, `acenter/api6.py`), each figure with its parts per day, its total, the total
  of the period before (`before`) and for some what there was most of (`top`); it is sent only to
  a role that may see what it counts (alerts and events: security; licences, credits, free licences: licences; devices:
  devices; accounts: users; actions: audit log), and `license=` counts credits or devices of one
  licence. The trial fills in earlier days with sample history; a real console counts only what
  really happened.

## Making it yours

* **Personalise** (user menu or the menu's last item): colours (seven sets; Onyx, with a near-black menu, is the default), an accent colour,
  light or dark or "like this device", text size, spacing, page width, wide or icon-only menu,
  reduced movement; the order of the menu and which pages are hidden; the four pages on a
  phone's tab bar; which dashboard cards are shown and in which order; table columns and rows
  per page. All of it is kept with the administrator's account on the server, so it is the same
  on every device.
* **For everyone** (Personalise, last tab; needs "manage settings"): the console's name, the
  organisation's name, the colours everyone starts from, a line on the sign-in page.
* **Logo**: `web/assets/img/wordmark.png` (987 x 64) has the letters of the OS wordmark
  (`live-build/home-ui/activation/wordmark.png`) in the owner's colours of 2026-12-23: a silver
  gradient for SPECTRA, blue #1D8FFF for NOX. The menu shows it at its own proportions.
* **Fonts**: Inter for text and Sora for headings and figures, the families and sizes of the
  Skills Uprise admin panel, served from `web/assets/fonts/` (SIL Open Font License; where the
  files came from is in the README there). No font is fetched from another site.

## The interface, for maintainers

Nothing is built or bundled: the browser loads `web/index.html`, six stylesheets and ES
modules. The page's security policy allows scripts, styles, fonts and images from this server
only, and no inline scripts or styles, so everything visual is a class or an attribute.

| File | What to change there |
|---|---|
| `web/assets/css/tokens.css` | every colour, radius, shadow, font and measure; themes, dark mode, density, text size |
| `web/assets/css/shell.css` | the frame: menu, top bar, attention strips, phone tab bar, search |
| `web/assets/css/components.css` | buttons, cards, tiles, tables, forms, dialogs, panels, toasts |
| `web/assets/css/charts.css` | the graphs: series and severity colours (light and dark), marks, hover card, legend, ranked bars |
| `web/assets/css/pages.css` | sign-in, dashboard, security pages, personalise |
| `web/assets/js/lib/nav.js` | the menu: add a page here (id, label, icon, address, permission) |
| `web/assets/js/main.js` | the routes: address, page function, menu item, permission |
| `web/assets/js/lib/ui.js` | the components pages are built from |
| `web/assets/js/lib/charts.js` | the graphs: `graphCard` (a page's graph with its period control), `dayChart`, `sparkline`, `ranked` |
| `web/assets/js/lib/dom.js` | `h()` and the icons (line shapes, 24 by 24) |
| `web/assets/js/views/` | one file per area |

* **A new page**: write `views/name.js` exporting `async function page(ctx)` that returns a
  `div.page`, add a route in `main.js` and an item in `lib/nav.js`.
* **A new colour set**: a `[data-theme="name"]` block in `tokens.css`, a `.swatch.t-name` rule
  in `components.css`, the name in `acenter/prefs.py` (`THEMES`) and in `lib/prefs.js` (`SIDE`).
* **Screen sizes**: over 1024 px the menu is at the side; at 1024 px and below it slides in and
  a tab bar sits at the bottom; at 820 px and below tables become cards (two per row on a
  tablet); at 640 px and below dialogs become bottom sheets and panels fill the screen.
* Everything a device or a person wrote is put into the page as text (`h()` uses `textContent`),
  never as markup.

### Without a mouse, and with a screen reader

The console is meant to be fully usable from the keyboard. What keeps it so, and what a new
page has to keep doing:

* **A part of a page that is drawn again keeps the focus.** `clear()` in `lib/dom.js` notes
  which control had the keyboard (by its `data-focus`, its `aria-label`, its label or its
  text) and gives it back to the same control of the new drawing; when that control is gone,
  the page or panel it was in gets it. So sorting, ticking rows, paging, tabs, choices and a
  refresh never throw anybody back to the top. In a list that repeats one name, give each
  control a `data-focus` of its own (the table does: `row:<id>`, `th:<column>`).
* **Another page**: the router (`main.js`) puts the focus on the new page's `h1`, so a screen
  reader reads the title and the next Tab is the page's first control. Every page has one `h1`.
* **Panels and dialogs** (`ui.panel`, `ui.dialog`, `ui.confirm`): the keyboard goes in at once,
  stays in (also when a form is replaced by its result), Escape closes, and the focus goes back
  to what opened it, or to the same control of the page if the page was drawn again meanwhile.
  A confirmation starts on Cancel on purpose.
* **The phone menu** is a modal drawer: the page behind it is inert while it is open, and its
  links cannot be reached while it is closed.
* **Not available now** is not `disabled`: a Save with nothing to save, or one that is busy,
  uses `ui.setAvailable(button, false)` (`aria-disabled`), so it looks dimmed, does nothing
  when pressed and still holds the focus. Use the `disabled` attribute only for what is never
  focused when it changes.
* **Names**: `ui.field(label, control)` ties the label to one input, or names a group of
  buttons; a switch or a set of choices without text of its own gets its row's title as the
  last argument of `ui.switchBox` / `ui.segmented`.
* **Leaving a page** closes what is open over it (`ui.closeLayers()`, called by the router). A
  panel that fetches something before it opens takes `const here = ui.pageToken()` when it is
  asked for and opens only `if (here())`, so it never appears over the next page.

## Checking it

```powershell
cd tests
python -m unittest test_signin test_console test_accounts test_prefs test_soc test_site test_credits test_stats test_pictures test_offers test_audience test_os_admin test_places
```

| Tool | What it does |
|---|---|
| `tests/test_*.py` | 237 tests of the server against a stand-in database (`../../scripts/mock-rtdb.py`), a stand-in for Firebase sign-in (`tests/fakefirebase.py`) and a website client (`tests/siteclient.py`) |
| `llm/test_spectranox_account.py` | the device's account module against this server, in one process |
| `tests/device_lab.py` | everything a device talks to, on this PC, for trying device programs |
| `tests/device-screens.sh` | drives the real licence screen with real keyboard and mouse input under a virtual display (Linux), checks the result and saves a picture of every page (eight flows, among them `website`: registration on the website, recovery with a code from its account page) |
| `live-build/scripts/test-activation-gate.sh` | the start-up gate as the installer writes it, with stand-in commands |
| `tests/shots.mjs` + `shots-plan.json` | 103 pictures of every page at desk, tablet and phone sizes with a headless browser; reports script errors; `SPX_TIMING=1` prints how long each step took |
| `tests/contact.py` | puts those pictures on sheets to look over |

## Not part of this folder

* Publishing model catalogs and OS releases stays in the vendor console (`spectranox-admin.py`):
  it needs local files. The site shows them and edits download links.
* The database rules (`../firebase-rules.json`) are unchanged by anything here.
