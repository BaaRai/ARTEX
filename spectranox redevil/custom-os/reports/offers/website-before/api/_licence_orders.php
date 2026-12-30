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
        }
    }
    $rows = $pdo->query("SELECT * FROM licence_edition WHERE listed = 1 ORDER BY edition_rank, label")->fetchAll(PDO::FETCH_ASSOC);
    $plans = le_plans($pdo);
    return array_map(static fn ($r) => lo_offer($plans[$r['edition_id']] ?? null, $r) + [
        'id' => $r['edition_id'], 'label' => $r['label'], 'rank' => (int) $r['edition_rank'], 'max_devices' => (int) $r['max_devices'],
        'max_tier' => $r['max_tier'], 'free' => (bool) $r['is_free'],
        'price_paise' => $r['price_paise'] === null ? null : (int) $r['price_paise'],
        'for_sale' => (bool) $r['for_sale'] && !$r['is_free'],
    ], $rows);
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
        'list_paise' => $o['list_paise'] === null ? null : (int) $o['list_paise'], 'discount_paise' => (int) $o['discount_paise'], 'coupon' => (string) $o['coupon_code'], 'months' => (int) $o['months'],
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

/** The buyer's orders, with the account to pay into only while one is unpaid. */
function lo_mine_answer(PDO $pdo, array $user): array
{
    lo_open_waiting($pdo);
    $orders = lo_mine($pdo, (int) $user['id']);
    foreach ($orders as &$o) {
        if ($o['has_proof'] && $o['status'] === 'payment_reported') {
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
