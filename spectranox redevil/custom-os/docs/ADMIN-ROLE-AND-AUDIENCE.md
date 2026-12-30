# Admin role on the laptop, and offers / banners / notices / plans per person and group (2026-12-27)

The contract between the laptop, the website and the Admin Center. Owner's decisions it follows:
* "customization options should be accessible only for super admin / admin roles ... disable it in the OS for all other users";
  "ability to customize or train AI should not be accessible for normal users".
* "during license activation as it verifies the license it should also check the privileges of the user ... also during upgrade".
* "from the admin panel the admin should be able to control plans, offers, notifications, banners for all users globally and
  individually or group wise as well"; "do it in the website too".

## 1. The role comes with the licence
* The licence record in the licence database (`licenses/<key hash>`, the record `check_license()` already reads) gains one
  optional text field **`role`**: `"admin"` or `"super_admin"`. Missing, or anything else = an ordinary user.
* Written only by the server side (service account; laptops cannot write it): the website when a licence is made (`le_issue`),
  when the owner's role changes, when the account is disabled, enabled or removed. Rule: role of the licence = role of the account
  that owns it, while that account is not disabled. A failed write never blocks the role change on the website; it is
  retried, and a periodic check puts differences right. Taking a role away is retried until it is done.
* The Admin Center: a super administrator can set or take away "OS administrator" on one licence (same field, audit-logged, password again).
* Laptop: `check_license()` returns `role` ("" for ordinary); activation, restore and every re-check store it with the licence
  state, so an upgrade or a change on the website is picked up at the next check. No answer from the server: the last verified role
  stays. Licence not active, revoked, expired, no licence, unreadable or odd value: not an admin (fail closed).
* One function decides everywhere: `spectranox_guard.is_os_admin()` (root side). Programs without root rights ask the control
  service: `entitlements` carries `"admin": true|false`. No answer = false.
* Honest limit, to be written in the code comment and never hidden: whoever has full sudo rights on their own laptop can
  change the programs on it. This hides and refuses customization for ordinary users; it is not a lock against a determined owner of the machine.

### Only for admins (hidden AND refused, also when started by command, link or address)
* AI Studio: menu entry, dock/search/application entry, `spectranox-studio` command, its local web page and every call of it.
* Training and customizing the AI from the terminal: training, retraining, corpus / Q&A, rules, routing aliases, tool
  definitions, wipe/reset of the AI, changing guardrails / ethics policy / customization files. Reading them stays allowed.
* Adding and removing desktop widgets, and any menu/panel/dock editing.
### For everyone, unchanged
* Choosing a model and online/own-key AI in Settings > AI; permission mode as today; moving the two widgets on the desktop
  (owner, later the same day: "user can reposition"); wallpaper; everything else.
* A hidden thing is simply absent. A refused command says: "Only an administrator can change this." Nothing more.

## 2. What a laptop is told
As in `live-build/security/admin-center/AUDIENCE-ROLLOUT-NOTE.md`, section 2, unchanged and binding for both sides:
`GET <site>/api/security-os.php?editions=1&device=<24 hex>&licence=<32 hex when activated>` answers
`{enabled, editions, notices, banners, today}`. Old answers without `notices`/`banners` stay valid (= none).
Limits, targets, places and field lengths are those of that note. Text is shown as text. An unknown value drops that item, never the answer.

## 3. The website is its own licence server on the live site
There the Admin Center is not connected, so the website keeps these itself, in its own database, with a page in the portal
("Offers & messages", privilege `licences`): groups, offers, banners, notices, and per person/group plan changes
(own price, hidden edition). When the website IS connected to the Admin Center (`lic_config()` set) the page is read-only
and says it is managed there, and answers come from `for-device` / `offer-check`.
* Audience of every item: everyone; one or more groups; one person (by account).
* Group = chosen people plus, optionally, automatic members by edition (Free / Security / Ultimate) or "no paid licence".
* Same rules and wording as the Admin Center (`acenter/audience.py, offers.py, banners.py, notices.py, plans.py`): most specific wins,
  then the lower price; days are days in India; the server alone decides what a buyer pays.
* The website shows them too: signed-in pages (own price, offer, banners, notices) and, for "everyone" only, the public
  Security OS / plans page.
