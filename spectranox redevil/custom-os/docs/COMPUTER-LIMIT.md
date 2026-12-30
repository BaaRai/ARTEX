# The number of computers of a plan is enforced (owner, 2026-12-27: "Yes, refuse extras")

Until now `max_devices` was only shown. Agreed with the owner: a computer over the limit is refused with a plain message and
an upgrade button; computers already active keep working; a person can remove an old computer on their website account.
Built after docs/ADMIN-ROLE-AND-AUDIENCE.md, in the same files.

## Who decides
The server, never the laptop: the website with its service account (own licence server), or the Admin Center when connected.
A computer "holds a place" when it has an activation row of that licence and was not removed. Limit = `max_devices` of the licence record.
* `POST <site>/api/os-device.php` `{"action":"take","key_hash":32hex,"machine":24hex,"token":64hex}`; `token` is the existing licence
  proof (HMAC of "spectranox-account-v1"), checked BEFORE anything is said. https only (loopback for tests).
  -> `{"ok":true}` holds a place already, or there was a free one and it is taken now (row written by the server);
  -> `{"ok":false,"reason":"limit","limit":1}`; `"removed"` (this computer was removed by the owner of the account: it must take a
  place again by typing the key); `"blocked"`, `"revoked"`, `"expired"`.
  One at a time per licence (a database lock), so two computers at once cannot share the last place.
* `{"action":"check", ...}` the same question without taking a place; used at the regular re-check.
* Computers active before this was switched on hold their places even when there are more than the limit; a new one is
  refused until the number is below the limit. A smaller plan later: the same rule, nobody is switched off.
* Removing (website account, full sign-in, never a laptop session; also staff): frees the place at once, ends its website and
  remote-control links, is logged. At most 3 removals per licence in 30 days by the person, staff without limit, so that one key cannot travel around.

## The laptop
* First activation, typing a key again and restore at start: licence check as today, then `take` (restore: `check`). `limit` ->
  code `device_limit`, not activated: "This key is already used on 1 computer, the most your plan allows." with "Upgrade" and
  "Manage my computers" (both open the website). Nothing about other computers is shown.
* Re-check: `removed` or `limit` -> not activated, screen as for an ended licence with its own sentence. No answer -> nothing changes.
* The website has no such page yet (404), is down, or gives rubbish: activation goes on as today and is asked again at the
  next re-check, where the answer counts. So an update of the OS before the website never stops a customer, and
  blocking the website only delays the answer.
* A key that came with the computer (nobody typed it) asks `check` first. `take` follows only when the answer is not
  `removed`; a removed computer comes back only when a person types the key.
* The key was typed and no answer came: the next re-checks ask `take` with `typed_ago` (seconds) until there is an answer.
  A removal made after the key was typed still counts.
* 429 `throttled` when a key is used: not activated, "Too many tries. Wait 5 minutes and try again." At a start with the
  note and at a re-check it changes nothing.
* `blocked` also comes for a paused licence or account: "This license cannot be used on this computer right now. Contact support."
* Every place that tells the state of the license (notices, AI assistant, updates, terminal) has its own words for
  `device_limit` and `device_removed`. They never say "revoked", "withdrawn" or "buy a new license".
* Old OS copies activate straight in the licence database; they appear as rows. The server puts places in the order
  of the server's own time (`seen`) and a new-style laptop is judged by it; old copies themselves cannot be refused until they are updated.

## Live systems, and computers without a number of their own
* A live system that keeps nothing has no proof at a start; it restores itself from the note `machines/<machine>`. So a computer
  without a place must not have that note: the server deletes it (only when it is about this licence) when it says `limit` or
  `removed`, when a computer is removed, and for waiting computers whenever the places of the licence are looked at.
* The number of a computer: board or product number; on a live system without one, the number of a built-in disk, then the fixed
  address of a built-in network card; last the number of the installed system, which is new at every live start. An installed
  system, or one that was activated with another number, keeps the number it has.
* When the number does change at every start, the laptop says `"changing": true`. The server marks that row, and the next start of
  such a computer takes over the place of the marked row that was quiet longest: one for one, never one more, and no removal of the
  person is used. For an ordinary computer a marked row gives way only after 2 quiet days. Rows of ordinary computers never give way.
* Remote control, the website button of the OS and credits need a place, not only a row.

## Changing the number of computers
Change it on the website (staff licence page, or the edition), or in the Admin Center when connected. Both first note who holds a
place. A number written straight into the licence database is safe only for computers that were seen before (they asked, or
somebody opened the account or staff page); old copies nobody has asked about yet would be judged by the new number.
