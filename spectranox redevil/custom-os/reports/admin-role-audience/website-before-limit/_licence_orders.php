<?php
declare(strict_types=1);

/* ==========================================================================
   Buying a Security OS edition (2026-12-23)

   The website takes the order, shows how to pay and records what was
   reported and confirmed. The team then issues the licence here (_licence_engine.php)
   and it shows up on the person's Security OS page. With an Admin Center
   connected instead, an administrator issues it there.

     requested -> awaiting_payment -> payment_reported -> paid -> issued
     (cancelled from any state before "paid" by the buyer or the team,
      and from "paid" by the team)

   There is no payment gateway (owner, 2026-12-23, as on SkillsUprise): people
   scan the QR code a super admin saved once (table licence_pay; not
   site_setting, which cms-transfer.php copies between sites), pay, and upload
   the screenshot. The team looks at it, checks the account and approves, or
   sends the order back with a reason. Screenshots are private files, opened
   through file.php only by the buyer and by people with "licences".
   ========================================================================== */

if (realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__) {
    http_response_code(404);
    exit;
}

const LO_OPEN  = ['requested', 'awaiting_payment', 'payment_reported', 'paid'];
const LO_CACHE = 600;
const LO_IMAGES = ['png', 'jpg', 'jpeg', 'webp'];
const LO_IMAGE_MAX = 8 * 1048576;

/** Check and store one picture in the private folder. Stops with a 4xx when it cannot be used. */
function lo_keep_image(PDO $pdo, array $file): string
{
    guard_upload_require($file, LO_IMAGES, LO_IMAGE_MAX);
    if (@getimagesize((string) $file['tmp_name']) === false) {
        guard_fail(415, 'This picture cannot be read. Send a PNG or JPG.');
    }
    $name = guard_private_name((string) $file['name'], LO_IMAGES);
    $rel  = guard_private_dir($pdo) . '/' . $name;
    if ($name === null || !move_uploaded_file((string) $file['tmp_name'], __DIR__ . '/' . $rel)) {
        guard_fail(500, 'The picture could not be saved. Please try again.');
    }
    return $rel;
}

/** Remove a picture this file stored earlier. */
function lo_drop_image(string $rel): void
{
    $full = $rel === '' ? null : guard_path_within($rel, __DIR__ . '/uploads');
    if ($full !== null && is_file($full)) {
        @unlink($full);
    }
}

/** Editions and prices, kept from the licence service's own list. */
function lo_editions(PDO $pdo, bool $refresh = false): array
{
    $age = $pdo->query("SELECT TIMESTAMPDIFF(SECOND, MAX(synced_at), NOW()) FROM licence_edition")->fetchColumn();
    if (($refresh || $age === null || $age === false || (int) $age > LO_CACHE)) {
        [$status, $cat] = lic_call($pdo, 'catalog');
        if ($status === 200 && is_array($cat['editions'] ?? null) && $cat['editions']) {
            $free = !empty($cat['free']['enabled']) ? (string) ($cat['free']['edition'] ?? '') : '';
            $pdo->exec('UPDATE licence_edition SET listed = 0');
            $st = $pdo->prepare(
                "INSERT INTO licence_edition (edition_id, label, edition_rank, max_devices, max_tier, is_free, listed, synced_at, price_paise)
                 VALUES (:i, :l, :r, :d, :t, :f, 1, NOW(), :p)
                 ON DUPLICATE KEY UPDATE label = VALUES(label), edition_rank = VALUES(edition_rank), max_devices = VALUES(max_devices),
                    max_tier = VALUES(max_tier), is_free = VALUES(is_free), listed = 1, synced_at = NOW()"
            );
            foreach ($cat['editions'] as $e) {
                $id = guard_str($e['id'] ?? '', 40);
                if ($id === '') {
                    continue;
                }
                $rank = (int) ($e['rank'] ?? 0);
                $st->execute([':i' => $id, ':l' => guard_str($e['label'] ?? '', 120), ':r' => $rank, ':d' => (int) ($e['max_devices'] ?? 0),
                    ':t' => guard_str((string) ($e['max_tier'] ?? ''), 20), ':f' => ($id === $free || $rank <= 1) ? 1 : 0, ':p' => LE_EDITIONS[$id]['price'] ?? null]);
            }
            lo_keep_cards($pdo);
        }
    }
    $rows = $pdo->query("SELECT * FROM licence_edition WHERE listed = 1 ORDER BY edition_rank, label")->fetchAll(PDO::FETCH_ASSOC);
    $plans = le_plans($pdo);
    $out = array_map(static fn ($r) => lo_offer($plans[$r['edition_id']] ?? null, $r) + [
        'id' => $r['edition_id'], 'label' => $r['label'], 'rank' => (int) $r['edition_rank'], 'order' => (int) $r['edition_rank'], 'max_devices' => (int) $r['max_devices'],
        'max_tier' => $r['max_tier'], 'free' => (bool) $r['is_free'],
        'price_paise' => $r['price_paise'] === null ? null : (int) $r['price_paise'],
        'for_sale' => (bool) $r['for_sale'] && !$r['is_free'],
    ], $rows);
    if (lo_prices_there($pdo)) {
        // Prices, words and order as the Admin Center sells them; one it does not list is not for sale.
        $cards = array_column($rows, 'ac_card', 'edition_id');
        foreach ($out as &$e) {
            $card = json_decode((string) $cards[$e['id']], true);
            $e = is_array($card) ? $card + $e : ['for_sale' => false] + $e;
        }
        unset($e);
        usort($out, static fn ($a, $b) => [$a['order'], $a['rank'], $a['id']] <=> [$b['order'], $b['rank'], $b['id']]);
    }
    return $out;
}

/** Ask the connected Admin Center how the editions are sold to everybody and keep the answer beside
    ours, so the last one still holds while it cannot be reached. An older one that does not know the
    question leaves the website's own prices in force. */
function lo_keep_cards(PDO $pdo): void
{
    if (lic_config() === null) {
        return;
    }
    [$status, $got] = lo_offer_call($pdo, 'plans', []);
    if ($status === 404) {
        $pdo->exec('UPDATE licence_edition SET ac_card = NULL');
        return;
    }
    if ($status !== 200 || !is_array($got['editions'] ?? null)) {
        return;
    }
    $pdo->exec('UPDATE licence_edition SET ac_card = NULL');
    $st = $pdo->prepare('UPDATE licence_edition SET ac_card = :c WHERE edition_id = :i');
    foreach (lo_cards($got['editions']) as $c) {
        unset($c['offer'], $c['plan']); // offers run by the day and are always asked for
        $st->execute([':c' => json_encode($c, JSON_UNESCAPED_UNICODE), ':i' => $c['id']]);
    }
}

/** Are the prices set in a connected Admin Center (Plans page) instead of here? */
function lo_prices_there(PDO $pdo): bool
{
    return lic_config() !== null && (bool) $pdo->query('SELECT 1 FROM licence_edition WHERE ac_card IS NOT NULL LIMIT 1')->fetchColumn();
}

/** The editions of an Admin Center answer in the form the website and the OS read. The lines of a card
    come as plain sentences there and carry a kind here. An entry that cannot be read is left out. */
function lo_cards(array $editions): array
{
    $int = static fn ($v, int $max) => is_int($v) && $v >= 0 && $v <= $max ? $v : null;
    $out = [];
    foreach ($editions as $c) {
        $rank = is_array($c) ? $int($c['rank'] ?? 0, 1000) : null;
        if ($rank === null || !is_string($c['id'] ?? null) || !preg_match('/^[a-z0-9_-]{1,40}$/D', $c['id']) || !is_string($c['label'] ?? null) || trim($c['label']) === '') {
            continue;
        }
        $free  = ($c['free'] ?? null) === true;
        $price = $free ? null : $int($c['price_paise'] ?? null, 1000000000);
        $price = $price === 0 ? null : $price;
        $lines = array_values(array_filter(is_array($c['lines'] ?? null) ? $c['lines'] : [], static fn ($t) => is_string($t) && trim($t) !== '' && mb_strlen($t) <= 80));
        $lines = array_slice($lines, 0, 8);
        $card  = ['id' => $c['id'], 'label' => guard_str($c['label'], 120), 'rank' => $rank, 'order' => $int($c['order'] ?? null, 1000) ?? $rank, 'free' => $free,
            'price_paise' => $price, 'months' => $int($c['months'] ?? null, 120) ?? 0, 'for_sale' => !$free, 'max_devices' => $int($c['max_devices'] ?? null, 1000000) ?? 0,
            'max_tier' => is_string($c['max_tier'] ?? null) ? guard_str($c['max_tier'], 20) : '', 'extras' => $lines, 'plan' => null,
            'lines' => array_map(static fn ($t) => ['kind' => 'more', 'text' => $t], $lines)];
        $offer = $free ? null : lo_offer_clean($c['offer'] ?? null, $price);
        $out[] = $card + ($offer === null ? [] : ['offer' => $offer]);
    }
    return $out;
}

/**
 * What the one who asks is shown today: ['editions', 'notices', 'banners', 'today'], for a computer
 * ($device, $licence) or for the signed-in person. An edition hidden from them is not in the list.
 * Never fails because of the offers and messages: then the editions are the ones for everybody.
 */
function lo_everything(PDO $pdo, string $device = '', string $licence = '', ?array $person = null): array
{
    $today = le_offer_today();
    if (lic_config() !== null) {
        $ask = array_filter(['device' => $device, 'licence' => $licence, 'person' => $person]);
        [$status, $got] = lo_offer_call($pdo, 'for-device', $ask);
        if ($person !== null && $status >= 400 && $status < 500 && $status !== 404) {
            // This person cannot be named there yet (a phone number to verify, ...): what everybody gets.
            [$status, $got] = lo_offer_call($pdo, 'for-device', []);
        }
        if ($status === 200 && is_array($got['editions'] ?? null)) {
            lo_editions($pdo); // our copy of the prices for everybody stays fresh for the day it does not answer
            $list = static fn ($v, int $max): array => array_slice(array_values(array_filter(is_array($v) ? $v : [], static fn ($x) => is_array($x) && is_string($x['id'] ?? null))), 0, $max);
            return ['editions' => lo_cards($got['editions']), 'notices' => $list($got['notices'] ?? null, OA_NOTICES_MAX), 'banners' => $list($got['banners'] ?? null, OA_BANNERS_MAX),
                'today' => is_string($got['today'] ?? null) && preg_match('/^\d{4}-\d\d-\d\d$/D', $got['today']) ? $got['today'] : $today];
        }
        $editions = lo_editions($pdo);
        // 404: an older Admin Center, which still answers "offers" by itself.
        return ['editions' => $status === 404 ? lo_with_offers($pdo, $editions, $device, $person) : $editions, 'notices' => [], 'banners' => [], 'today' => $today];
    }
    $editions = lo_editions($pdo);
    try {
        $uid  = (int) ($person['id'] ?? 0);
        $who  = oa_who($pdo, $uid, $device, $licence);
        $mine = oa_editions($pdo, $editions, $who);
        return ['editions' => lo_put_offers($mine, le_offers($pdo, $uid, $device, lo_priced($mine), $who)['offers']),
            'notices' => oa_notices($pdo, $who), 'banners' => oa_banners($pdo, $who, $mine), 'today' => $today];
    } catch (Throwable $e) {
        error_log('[spectranox] offers and messages: ' . $e->getMessage());
        return ['editions' => $editions, 'notices' => [], 'banners' => [], 'today' => $today];
    }
}

/** The same within the limits a computer is promised: at most 8 lines on a card, of 80 characters. */
function lo_for_computer(array $all): array
{
    foreach ($all['editions'] as &$e) {
        $e['lines'] = array_map(static fn ($l) => ['text' => mb_strlen($l['text']) > 80 ? rtrim(mb_substr($l['text'], 0, 79)) . '…' : $l['text']] + $l, array_slice($e['lines'], 0, 8));
    }
    unset($e);
    return $all;
}

/** An edition that is hidden from this person but already theirs (a licence, an open order) stays on
    their own pages, without being for sale. */
function lo_keep_theirs(PDO $pdo, array $editions, array $ids): array
{
    $have = array_column($editions, 'id');
    $gone = array_diff(array_unique($ids), $have);
    foreach ($gone === [] ? [] : lo_editions($pdo) as $e) {
        if (in_array($e['id'], $gone, true)) {
            $editions[] = ['for_sale' => false] + $e;
        }
    }
    if ($gone !== []) {
        usort($editions, static fn ($a, $b) => [$a['order'], $a['rank'], $a['id']] <=> [$b['order'], $b['rank'], $b['id']]);
    }
    return $editions;
}

/**
 * The edition as this buyer can buy it, with the price that is theirs, or null when it is not for sale
 * to them. ['old_console' => true] in it: a connected Admin Center that keeps no prices.
 * Throws LeError when a connected Admin Center does not answer: a price is never guessed.
 */
function lo_buy_card(PDO $pdo, array $person, string $edition): ?array
{
    $pick = static function (array $all) use ($edition): ?array {
        $e = array_column($all, null, 'id')[$edition] ?? null;
        return $e !== null && $e['for_sale'] && !$e['free'] ? $e : null;
    };
    if (lic_config() === null) {
        return $pick(oa_editions($pdo, lo_editions($pdo), oa_who($pdo, (int) $person['id']), true));
    }
    [$status, $got] = lo_offer_call($pdo, 'plans', ['person' => $person]);
    if ($status === 404) {
        $e = $pick(lo_editions($pdo));
        return $e === null ? null : $e + ['old_console' => true];
    }
    if ($status !== 200 || !is_array($got['editions'] ?? null)) {
        throw new LeError('The price cannot be checked right now. Please try again in a few minutes.', 503, 'unavailable');
    }
    $e = $pick(lo_cards($got['editions']));
    unset($e['offer']); // whether an offer is given is asked by its id
    return $e;
}

/** What an edition includes: its limits, and the same in words. The team's own lines follow. */
function lo_offer(?array $p, array $row): array
{
    $extras = json_decode((string) ($row['extras'] ?? ''), true);
    $extras = array_values(array_filter(is_array($extras) ? $extras : [], 'is_string'));
    if ($p === null) {
        return ['months' => 0, 'plan' => null, 'lines' => array_map(static fn ($t) => ['kind' => 'more', 'text' => $t], $extras), 'extras' => $extras];
    }
    $n = static fn ($v) => rtrim(rtrim(number_format((float) $v, 2, '.', ''), '0'), '.');
    $lines = [
        ['kind' => 'computers', 'text' => $p['max_devices'] === 1 ? '1 computer' : "{$p['max_devices']} computers"],
        ['kind' => 'model', 'text' => 'On-device AI up to ' . $n($p['model_b']) . 'B'],
        ['kind' => $p['tokens_m'] > 0 ? 'online' : 'offline', 'text' => $p['tokens_m'] > 0 ? 'Online AI, ' . $n($p['tokens_m']) . 'M tokens a month' : 'Works on your computer only, no online AI'],
        ['kind' => 'scan', 'text' => match ($p['scan']) {
            'listed' => 'Scan our practice targets',
            'own' => $p['sites'] === 1 ? 'Scan your own website, 1 a month' : "Scan your own websites, up to {$p['sites']} a month",
            default => 'Scan unlimited websites you may test',
        }],
    ];
    return ['months' => (int) $p['months'], 'extras' => $extras, 'lines' => array_merge($lines, array_map(static fn ($t) => ['kind' => 'more', 'text' => $t], $extras)),
        'plan' => array_intersect_key($p, array_flip(['max_devices', 'model_b', 'tokens_m', 'scan', 'sites', 'months', 'targets', 'max_tier']))];
}

/** Rupees as typed -> paise; null = no price; false = not a price. */
function lo_price($raw)
{
    $t = str_replace([',', ' ', '₹'], '', guard_str(is_scalar($raw) ? (string) $raw : '', 20));
    if ($t === '') {
        return null;
    }
    if (!preg_match('/^\d{1,8}(\.\d{1,2})?$/', $t) || (float) $t <= 0) {
        return false;
    }
    return (int) round((float) $t * 100);
}

/** Codes are typed by hand: case and spaces do not matter. */
function lo_code($raw): string
{
    return strtoupper((string) preg_replace('/\s+/', '', guard_str(is_scalar($raw) ? (string) $raw : '', 40)));
}

/**
 * What a person pays for an edition with a coupon: [discount in paise, code].
 * Throws LeError with words for the buyer. Inside a transaction $lock keeps the
 * last use of a code from being given to two people.
 */
function lo_discount(PDO $pdo, int $userId, array $e, string $code, bool $lock = false): array
{
    if ($code === '') {
        return [0, ''];
    }
    $st = $pdo->prepare('SELECT *, (valid_until IS NOT NULL AND valid_until < CURDATE()) AS ended FROM licence_coupon WHERE code = :c' . ($lock ? ' FOR UPDATE' : ''));
    $st->execute([':c' => $code]);
    $c = $st->fetch(PDO::FETCH_ASSOC);
    if (!$c || !$c['active']) {
        throw new LeError('This coupon code is not valid.', 422, 'coupon');
    }
    if ($c['ended']) {
        throw new LeError('This coupon code has ended.', 422, 'coupon');
    }
    if ($c['edition_id'] !== '' && $c['edition_id'] !== $e['id']) {
        throw new LeError('This coupon code is for another edition.', 422, 'coupon');
    }
    if ($e['price_paise'] === null) {
        throw new LeError('A coupon needs a price. Ask us for the price first.', 422, 'coupon');
    }
    $st = $pdo->prepare("SELECT COUNT(*) AS uses, COALESCE(SUM(user_id = :u), 0) AS mine FROM licence_order WHERE coupon_code = :c AND status <> 'cancelled'" . ($lock ? ' LOCK IN SHARE MODE' : ''));
    $st->execute([':u' => $userId, ':c' => $code]);
    $n = $st->fetch(PDO::FETCH_ASSOC);
    if ($c['once_each'] && (int) $n['mine'] > 0) {
        throw new LeError('You have already used this coupon code.', 409, 'coupon');
    }
    if ((int) $c['max_uses'] > 0 && (int) $n['uses'] >= (int) $c['max_uses']) {
        throw new LeError('This coupon code has been used up.', 409, 'coupon');
    }
    $off = $c['kind'] === 'percent' ? intdiv($e['price_paise'] * (int) $c['value'], 100) : (int) $c['value'];
    return [min($off, $e['price_paise']), $code];
}

/* ---------------------------------------------------------------- offers
   An offer is a lower price for some days, for everyone or for one person. The
   Admin Center decides (calls "offers" and "offer-check" of SITE-API.md); a
   website that is its own licence server answers the same from licence_offer.
   The price is always the one the server worked out: never one from a page. */

/* OFFER + COUPON (owner has not decided yet, 2026-12-26; this is the suggested rule):
   they do NOT combine. When a buyer has both, each price is worked out from the
   normal price and the LOWER one is charged; the other one is left unused (a
   coupon that loses is not counted as used). With the same price the offer is used.
   To let a coupon come off the offer price instead, set this to true: nothing
   else has to change. */
const LO_OFFER_WITH_COUPON = false;

/** The offer id of a link, or '' when it has none or it is not one. */
function lo_offer_id($raw): string
{
    $id = strtolower(guard_str(is_scalar($raw) ? (string) $raw : '', 32));
    return preg_match('/^[a-z0-9-]{1,32}$/', $id) ? $id : '';
}

/** The device id a computer sent with its request, or ''. */
function lo_device($raw): string
{
    $id = strtolower(trim(is_string($raw) ? $raw : ''));
    return preg_match('/^[0-9a-f]{24}$/', $id) ? $id : '';
}

/** The licence (the hash of its key) it says it runs on, or ''. */
function lo_licence($raw): string
{
    $id = strtolower(trim(is_string($raw) ? $raw : ''));
    return preg_match('/^[0-9a-f]{32}$/', $id) ? $id : '';
}

/** One of the two offer calls. Never throws: [0, []] means "no answer", and then there is no offer. */
function lo_offer_call(PDO $pdo, string $name, array $body): array
{
    try {
        [$status, $got] = lic_call($pdo, $name, $body);
        return [$status, is_array($got) ? $got : []];
    } catch (Throwable $e) {
        error_log('[spectranox] offers: ' . $name . ' failed: ' . $e->getMessage());
        return [0, []];
    }
}

/** Only what a page shows of an offer, and only when it is a real lower price. */
function lo_offer_clean($o, ?int $normal): ?array
{
    if (!is_array($o) || !is_string($o['id'] ?? null) || lo_offer_id($o['id']) !== $o['id'] || !is_int($o['price_paise'] ?? null)
        || $normal === null || $o['price_paise'] < 1 || $o['price_paise'] >= $normal) {
        return null;
    }
    $out = ['id' => $o['id'], 'label' => guard_str($o['label'] ?? '', 40), 'price_paise' => $o['price_paise']];
    if (is_string($o['ends'] ?? null) && preg_match('/^\d{4}-\d\d-\d\d$/', $o['ends'])) {
        $out['ends'] = $o['ends'];
    }
    return $out + ['scope' => in_array($o['scope'] ?? null, ['user', 'group'], true) ? $o['scope'] : 'all'];
}

/**
 * The editions, each with at most one "offer": {id, label, price_paise, ends?, scope}.
 * $device: the device id a computer sent; $person: the signed-in person, for their own offer.
 * An edition without an offer is unchanged, and so is the whole list when the offers cannot be asked.
 */
function lo_with_offers(PDO $pdo, array $editions, string $device = '', ?array $person = null): array
{
    $prices = lo_priced($editions);
    if ($prices === []) {
        return $editions;
    }
    [$status, $got] = lo_offer_call($pdo, 'offers', ($person === null ? [] : ['person' => $person]) + ($device === '' ? [] : ['device' => $device]) + ['prices' => $prices]);
    return $status === 200 && is_array($got['offers'] ?? null) ? lo_put_offers($editions, $got['offers']) : $editions;
}

/** The prices an offer is measured against. Only what can be bought: an edition that is not on sale shows no offer. */
function lo_priced(array $editions): array
{
    $can = array_filter($editions, static fn ($e) => $e['price_paise'] !== null && !$e['free'] && $e['for_sale']);
    return array_column($can, 'price_paise', 'id');
}

function lo_put_offers(array $editions, array $offers): array
{
    $prices = lo_priced($editions);
    foreach ($editions as &$e) {
        $o = isset($prices[$e['id']]) ? lo_offer_clean($offers[$e['id']] ?? null, $e['price_paise']) : null;
        if ($o !== null) {
            $e['offer'] = $o;
        }
    }
    unset($e);
    return $editions;
}

/**
 * $e is the edition as lo_buy_card() gives it: its price is the normal price of this very buyer.
 * What a person pays for an edition, with the offer of their link and the coupon they typed:
 *   ['list' => normal price, 'off' => taken off, 'total' => to pay, 'coupon' => code used or '',
 *    'offer' => the offer used or null, 'offer_message' => why the offer was not given or '',
 *    'not_combined' => 'coupon' | 'offer' | '' (the one left unused, see LO_OFFER_WITH_COUPON)]
 * Throws LeError for a coupon that cannot be used, as lo_discount does. $ref: the reference of the
 * order being written; with it the Admin Center notes that the offer was used.
 */
function lo_charge(PDO $pdo, int $userId, array $e, array $person, string $offerId, string $code, bool $lock = false, string $ref = ''): array
{
    $list = $e['price_paise'];
    $out  = ['list' => $list, 'off' => 0, 'total' => $list, 'coupon' => '', 'offer' => null, 'offer_message' => '', 'not_combined' => ''];
    $offer = null;
    // A connected Admin Center that keeps the prices is always asked, and by its own price list.
    $there = lic_config() !== null && empty($e['old_console']);
    if ($there || ($offerId !== '' && $list !== null)) {
        $ask = ['offer' => $offerId, 'edition' => $e['id'], 'person' => $person] + ($there ? [] : ['prices' => [$e['id'] => $list]]);
        [$status, $c] = lo_offer_call($pdo, 'offer-check', $ask);
        if ($there) {
            if ($status !== 200 || !array_key_exists('list_paise', $c) || ($c['list_paise'] !== null && (!is_int($c['list_paise']) || $c['list_paise'] < 1))) {
                throw new LeError('The price cannot be checked right now. Please try again in a few minutes.', 503, 'unavailable');
            }
            $list = $e['price_paise'] = $c['list_paise'];
            $out  = ['list' => $list, 'total' => $list] + $out;
        }
    }
    if ($offerId !== '' && $list !== null) {
        $offer = $status === 200 && ($c['valid'] ?? null) === true ? lo_offer_clean(['id' => $offerId, 'price_paise' => $c['price_paise'] ?? null] + (is_array($c['offer'] ?? null) ? $c['offer'] : []), $list) : null;
        if ($offer === null) {
            $say = $status === 200 ? guard_str($c['message'] ?? '', 200) : '';
            $out['offer_message'] = $say !== '' ? $say : 'This offer is not available at the moment.';
        }
    }
    if ($offer !== null && LO_OFFER_WITH_COUPON) {
        [$off, $used] = lo_discount($pdo, $userId, ['price_paise' => $offer['price_paise']] + $e, $code, $lock);
        $out = ['off' => $list - $offer['price_paise'] + $off, 'total' => $offer['price_paise'] - $off, 'coupon' => $used, 'offer' => $offer] + $out;
    } else {
        [$off, $used] = lo_discount($pdo, $userId, $e, $code, $lock);
        if ($offer !== null && ($used === '' || $offer['price_paise'] <= $list - $off)) {
            $out = ['off' => $list - $offer['price_paise'], 'total' => $offer['price_paise'], 'offer' => $offer, 'not_combined' => $used === '' ? '' : 'coupon'] + $out;
        } else {
            $out = ['off' => $off, 'total' => $list === null ? null : $list - $off, 'coupon' => $used, 'not_combined' => $offer === null ? '' : 'offer'] + $out;
        }
    }
    if ($out['offer'] !== null && $ref !== '' && lic_config() !== null) {
        // The order is about to be written: asked once more with its reference, which the Admin
        // Center keeps in its own log. An offer that ended in this moment is not charged.
        [$status, $c] = lo_offer_call($pdo, 'offer-check', $ask + ['order' => $ref]);
        if ($status !== 200 || ($c['valid'] ?? null) !== true || ($c['price_paise'] ?? null) !== $out['offer']['price_paise']) {
            throw new LeError('The price has changed. Check it and try again.', 409, 'price_changed');
        }
    }
    return $out;
}

/** The same, as the payment page gets it. */
function lo_charge_answer(array $p): array
{
    return ['list_paise' => $p['list'], 'discount_paise' => $p['off'], 'price_paise' => $p['total'], 'coupon' => $p['coupon'],
        'offer' => $p['offer'], 'offer_message' => $p['offer_message'] === '' ? '' : $p['offer_message'] . ($p['coupon'] === '' ? ' You pay the normal price.' : ''), 'not_combined' => $p['not_combined'],
        'note' => match ($p['not_combined']) {
            'coupon' => 'An offer and a coupon cannot be used together. Your offer gives the lower price, so your coupon was not used.',
            'offer'  => 'An offer and a coupon cannot be used together. Your coupon gives the lower price, so it is used instead of the offer.',
            default  => '',
        }];
}

/** The website's own copy of the offers, for the team's page. */
function lo_offers_kept(PDO $pdo): array
{
    $today = le_offer_today();
    // Only the ones of the file: those made on the website have their own page (os-audience.php).
    $rows = array_filter(le_offer_rows($pdo), static fn ($r) => $r['source'] === 'file');
    return array_values(array_map(static fn ($r) => ['id' => $r['id'], 'edition' => $r['edition'], 'label' => $r['label'], 'price_paise' => $r['price_paise'], 'starts' => $r['starts'], 'ends' => $r['ends'],
        'scope' => $r['scope'], 'computers' => count($r['devices']), 'licences' => count($r['licences']),
        'state' => oa_state($r, $today)], $rows));
}

function lo_coupons(PDO $pdo): array
{
    return array_map(static fn ($c) => ['code' => $c['code'], 'kind' => $c['kind'], 'value' => $c['kind'] === 'percent' ? (int) $c['value'] : $c['value'] / 100, 'edition' => $c['edition_id'],
        'max_uses' => (int) $c['max_uses'], 'once_each' => (bool) $c['once_each'], 'valid_until' => $c['valid_until'], 'active' => (bool) $c['active'], 'ended' => (bool) $c['ended'], 'uses' => (int) $c['uses']],
        $pdo->query("SELECT c.*, (c.valid_until IS NOT NULL AND c.valid_until < CURDATE()) AS ended,
            (SELECT COUNT(*) FROM licence_order o WHERE o.coupon_code = c.code AND o.status <> 'cancelled') AS uses
            FROM licence_coupon c ORDER BY c.active DESC, c.created_at DESC, c.code LIMIT 200")->fetchAll(PDO::FETCH_ASSOC));
}

function lo_row(array $o, bool $staff = false): array
{
    $out = [
        'id' => (int) $o['id'], 'ref' => $o['ref'], 'edition' => $o['edition_id'], 'edition_label' => $o['edition_label'], 'status' => $o['status'],
        'price_paise' => $o['price_paise'] === null ? null : (int) $o['price_paise'],
        'list_paise' => $o['list_paise'] === null ? null : (int) $o['list_paise'], 'discount_paise' => (int) $o['discount_paise'], 'coupon' => (string) $o['coupon_code'], 'offer' => (string) ($o['offer_id'] ?? ''), 'months' => (int) $o['months'],
        'pay_note' => (string) $o['pay_note'], 'pay_link' => (string) $o['pay_link'], 'pay_reference' => (string) $o['pay_reference'],
        'has_proof' => ($o['pay_proof'] ?? '') !== '',
        'buyer_note' => (string) $o['buyer_note'], 'team_note' => (string) $o['team_note'],
        'created_at' => $o['created_at'], 'updated_at' => $o['updated_at'],
    ];
    if ($staff) {
        $out += ['user_id' => (int) $o['user_id'], 'name' => $o['u_name'] ?? null, 'email' => $o['u_email'] ?? null, 'phone' => $o['u_phone'] ?? null,
            'phone_verified' => !empty($o['u_phone_at']), 'company' => $o['u_company'] ?? null, 'handled_by' => $o['handled_by']];
    }
    return $out;
}

function lo_mine(PDO $pdo, int $userId): array
{
    $st = $pdo->prepare("SELECT * FROM licence_order WHERE user_id = :u ORDER BY id DESC LIMIT 30");
    $st->execute([':u' => $userId]);
    return array_map('lo_row', $st->fetchAll(PDO::FETCH_ASSOC));
}

/** Where buyers pay, or null when nothing is saved yet. qr_url is signed for $user. */
function lo_pay(PDO $pdo, array $user): ?array
{
    $r = $pdo->query('SELECT payee, upi_id, bank_name, account_no, ifsc, qr_path FROM licence_pay WHERE id = 1')->fetch(PDO::FETCH_ASSOC);
    if (!$r || ($r['upi_id'] === '' && $r['account_no'] === '' && $r['qr_path'] === '')) {
        return null;
    }
    $r['qr_url'] = $r['qr_path'] === '' ? null : guard_file_url($pdo, $user, 'licence_qr', 1);
    unset($r['qr_path']);
    return $r;
}

/** Orders placed before there was a place to pay open for payment once there is one. */
function lo_open_waiting(PDO $pdo): void
{
    $pdo->exec("UPDATE licence_order o JOIN licence_pay p ON p.id = 1 AND (p.upi_id <> '' OR p.account_no <> '' OR p.qr_path <> '')
        SET o.status = 'awaiting_payment' WHERE o.status = 'requested' AND o.price_paise > 0");
}

/** The orders made in this very laptop session. */
function lo_laptop_orders(PDO $pdo, array $user): array
{
    $st = $pdo->prepare('SELECT id FROM licence_order WHERE user_id = :u AND os_session_id = :s');
    $st->execute([':u' => $user['id'], ':s' => $user['laptop']['id']]);
    return array_map('intval', $st->fetchAll(PDO::FETCH_COLUMN));
}

/** The licences issued for those orders, with their keys: the only ones a laptop session may show. */
function lo_laptop_licences(PDO $pdo, array $user): array
{
    $ids = lo_laptop_orders($pdo, $user);
    if ($ids === [] || lic_config() !== null || !le_ready($pdo)) {
        return [];
    }
    $st = $pdo->prepare('SELECT * FROM licence WHERE user_id = :u AND order_id IN (' . implode(',', $ids) . ') ORDER BY created DESC');
    $st->execute([':u' => $user['id']]);
    return array_map(static fn ($r) => le_view($pdo, $r, true), $st->fetchAll(PDO::FETCH_ASSOC));
}

/** The buyer's orders, with the account to pay into only while one is unpaid. */
function lo_mine_answer(PDO $pdo, array $user): array
{
    lo_open_waiting($pdo);
    $orders = lo_mine($pdo, (int) $user['id']);
    $here = isset($user['laptop']) ? lo_laptop_orders($pdo, $user) : null; // null: a full session, which sees every screenshot
    foreach ($orders as &$o) {
        if ($o['has_proof'] && $o['status'] === 'payment_reported' && ($here === null || in_array($o['id'], $here, true))) {
            $o['proof_url'] = guard_file_url($pdo, $user, 'licence_proof', $o['id']);
        }
    }
    unset($o);
    return ['orders' => $orders, 'pay' => in_array('awaiting_payment', array_column($orders, 'status'), true) ? lo_pay($pdo, $user) : null];
}

/** A paid order is finished once the licence it was for exists. */
function lo_settle(PDO $pdo, array $user, array $licences): void
{
    $st = $pdo->prepare("SELECT id, ref, edition_id, UNIX_TIMESTAMP(created_at) AS made FROM licence_order WHERE user_id = :u AND status = 'paid'");
    $st->execute([':u' => $user['id']]);
    foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $o) {
        foreach ($licences as $l) {
            $issued = strtotime((string) ($l['issued'] ?? ''));
            if (($l['state'] ?? '') === 'active' && ($l['edition'] ?? '') === $o['edition_id'] && $issued !== false && $issued >= (int) $o['made']) {
                $pdo->prepare("UPDATE licence_order SET status = 'issued' WHERE id = :i AND status = 'paid'")->execute([':i' => $o['id']]);
                guard_log($pdo, $user, 'licence.order_issued', ['category' => 'client', 'target' => ['licence_order', $o['id']], 'summary' => 'Licence for order ' . $o['ref'] . ' is on the account']);
                break;
            }
        }
    }
}

/** Tell the team by e-mail, as the contact form does. Never fails the order. */
function lo_tell_team(string $subject, string $text): void
{
    if (guard_is_local_host()) {
        return;
    }
    $to   = getenv('SPECTRANOX_CONTACT_TO') ?: 'contact@spectranox.in';
    $from = getenv('SPECTRANOX_CONTACT_FROM') ?: 'no-reply@spectranox.in';
    @mail($to, guard_header_text($subject, 150), $text, "From: {$from}\r\nContent-Type: text/plain; charset=utf-8\r\n");
}

/** One step, only from the states it may follow. False = somebody was faster. */
function lo_step(PDO $pdo, int $id, array $from, string $to, array $set = []): bool
{
    $sql = 'status = :to';
    $p = [':to' => $to, ':id' => $id];
    foreach ($set as $k => $v) {
        $sql .= ", $k = :$k";
        $p[":$k"] = $v;
    }
    $in = implode(',', array_map(static fn ($s) => "'" . $s . "'", $from));
    $st = $pdo->prepare("UPDATE licence_order SET $sql, updated_at = NOW() WHERE id = :id AND status IN ($in)");
    $st->execute($p);
    return $st->rowCount() > 0;
}
