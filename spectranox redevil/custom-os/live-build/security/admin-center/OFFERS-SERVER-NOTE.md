# Offers: what still has to change on the website (spectranox.in)

The Admin Center keeps the offers, decides which one a computer is shown and what a buyer pays.
The address the OS really asks, `https://spectranox.in/api/security-os.php?editions=1`, and the
order (`action: quote`, `action: order`) are PHP files of the website, not part of this folder.
Until the changes below are made there, **no offer reaches the OS and no offer price is charged.**

Files on the website: `api/security-os.php`, `api/_licence_orders.php`, `api/_licence_engine.php`,
`api/schema.sql`, and the purchase page of the React site.

## 1. The editions answer (`GET ?editions=1`)

1. Read `device` from the query. Keep it only if it matches `^[0-9a-f]{24}$`, else use `''`.
2. After `lo_editions($pdo)`, ask for the offers and add at most one to each edition:

   ```php
   $prices = [];
   foreach ($editions as $e) { if ($e['price_paise'] !== null) { $prices[$e['id']] = $e['price_paise']; } }
   [$status, $got] = lic_call($pdo, 'offers', ['device' => $device, 'prices' => (object) $prices]);
   foreach ($editions as &$e) {
       $o = $status === 200 ? ($got['offers'][$e['id']] ?? null) : null;
       if (is_array($o) && is_int($o['price_paise']) && $e['price_paise'] !== null && $o['price_paise'] < $e['price_paise']) {
           $e['offer'] = array_intersect_key($o, array_flip(['id', 'label', 'price_paise', 'ends', 'scope']));
       }
   }
   ```

3. If the call fails, send the editions without offers. Never fail the whole answer because of it.
4. The answer now depends on `device`: keep `Cache-Control: no-store, private`, and do not put the
   answer with offers into any cache that is shared between computers.
5. For the signed-in pages (`action: overview`, `action: checkout`) do the same, and add the
   `person` that the other calls already send, so a person sees their own offer on the website too.

## 2. The price that is charged (`action: quote` and `action: order`)

The link from the OS carries `offer=<id>`. The purchase page passes it on as `offer` in the body of
`quote` and `order`. The server then does this, in both actions, before the coupon:

1. `$offer = strtolower(guard_str($body['offer'] ?? '', 32))`; ignore it unless it matches `^[a-z0-9-]{1,32}$`.
2. With an offer, call

   ```php
   [$status, $c] = lic_call($pdo, 'offer-check', ['offer' => $offer, 'edition' => $e['id'],
       'prices' => [$e['id'] => $e['price_paise']], 'person' => $person,   // as in the other calls
       'device' => $device,                                                // if the page has it, else leave out
       'order' => $ref]);                                                  // only in "order": the new order's reference
   ```

3. Only when `$status === 200 && $c['valid'] === true`: the price is `$c['price_paise']`.
   In every other case the price is the normal one, and the page shows `$c['message']`
   (for example "This offer has ended."). **Never take a price from the page or the link.**
4. Write the order with `list_paise` = the normal price, `discount_paise` = normal price minus offer
   price, `price_paise` = the offer price, and the offer's id in a new column:
   `ALTER TABLE licence_order ADD COLUMN offer_id VARCHAR(32) NULL;`
5. In `order`, make `$ref` before the call (it is sent as `order`, which puts the order into the
   Admin Center's audit log), and keep the existing `total` check: a page that shows an older price
   gets `price_changed` and asks again.
6. Decide once: an offer and a coupon together. Suggested: not together, the lower of the two
   prices is used. As the code is today the coupon would be taken off the offer price.

## 3. If the website is not connected to the Admin Center (its own licence engine)

`lic_call()` then goes to `le_call()` in `_licence_engine.php`, which does not know `offers` and
`offer-check`. Add both there, with the same answers, from a table filled from the Admin Center's
file (Offers page, **File for the website**, `spectranox-offers.json`):

```sql
CREATE TABLE licence_offer (
  id VARCHAR(32) PRIMARY KEY, edition_id VARCHAR(40) NOT NULL, label VARCHAR(40) NOT NULL,
  price_paise INT NOT NULL, starts DATE NULL, ends DATE NULL, scope ENUM('all','group','user') NOT NULL,
  devices JSON NULL, licences JSON NULL
);
```

* Import: replace all rows with the file's `offers` (a small form in Licence orders, for people
  with "licences"). An offer ended in the Admin Center is no longer in the file, so it goes away.
  The file has to be imported again after every change on the Offers page.
* An offer holds when: today (date in `Asia/Kolkata`) is from `starts` to `ends` (empty = no limit),
  and `price_paise` is lower than the edition's price on the website.
* `scope = 'user'` in `offers`: the `device` of the request is in `devices`, or (signed in) one of
  the person's licences from `le_owned()` is in `licences`, or one of their devices is in `devices`.
* `scope = 'user'` in `offer-check`: the buyer must be signed in, and one of their licences or
  devices must match. A `device` that only came with the request is not proof of who is buying.
* `scope = 'group'` (an offer for groups, added 2026-12-26) carries `devices` and `licences` too:
  everybody the groups come to at the moment the file was made. Treat it exactly like `user`. A
  group changes, so take the file again after members change.
* Per edition send one offer: a `user` one before a `group` one before an `all` one, then the lower price.
* Answers: `offers` gives `{"offers": {"<edition id>": {id, label, price_paise, ends?, scope}}}`;
  `offer-check` gives `{"valid": bool, "price_paise": int, "list_paise": int, "reason": "...", "message": "..."}`
  (reasons and sentences: `acenter/offers.py`, `WHY`).

## 4. Keep the normal prices the same in both places

The Offers page has "Normal prices". They are what an offer is checked against when it is made.
The website sends its own prices with every call (`prices`), and those win, so an offer that is
not lower than the website's price is never shown or charged. Still, set both to the same value
(today: Security Edition Rs 7,499, Ultimate Security Edition Rs 16,499).

## 5. The purchase page of the website

Read `offer` from the address, send it with `quote` and `order`, show the offer's name, the
normal price struck through and the offer price from the server's answer, and the server's
sentence when the offer is not given.

**Since 2026-12-26** there is one call that carries the editions with the offer, the notices and the
banners for one computer (`for-device`), and the Plans page makes the Admin Center the place where
prices are kept. `AUDIENCE-ROLLOUT-NOTE.md` describes that step; sections 1 and 4 above are then
replaced by it, sections 2, 3 and 5 stay as they are.

The two calls are described in `SITE-API.md` ("offers", "offer-check"); the rules are tested in
`tests/test_offers.py`.
