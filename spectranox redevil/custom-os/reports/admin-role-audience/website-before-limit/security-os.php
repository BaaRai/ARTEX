<?php
declare(strict_types=1);

/* The signed-in person's Spectranox Security OS licences.

   GET                                      -> { enabled }
   GET ?editions=1[&device=<24 hex>[&licence=<32 hex>]]
                                            -> { enabled, editions, notices, banners, today }, for the public page and
                                               the plans screen of the OS. An edition with an offer running today has
                                               "offer": { id, label, price_paise, ends?, scope }. device and licence =
                                               the computer that asks, so it also gets what is made for its owner or
                                               their groups; without them it is what everybody gets. An edition that
                                               is hidden from the one who asks is not in the list. The fields of a
                                               notice and a banner: AUDIENCE-ROLLOUT-NOTE.md of the Security OS project
   POST {action:'tier'}                     -> { edition_label | null, expires }
   POST {action:'checkout', edition}        -> { edition, orders, pay, phone_ok, notices, banners, today }, for the
                                               payment page; edition has the person's own price
   POST {action:'quote', edition, coupon, offer} -> { list_paise, discount_paise, price_paise, coupon, offer | null,
                                               offer_message, not_combined, note }
   POST {action:'order', edition, note, coupon, offer} -> { orders }
        offer = the id from the link (?offer=<id>). The server checks it and decides the price; an offer and
        a coupon are not used together, the lower price wins (LO_OFFER_WITH_COUPON in _licence_orders.php)
   POST {action:'site_add'|'site_remove', hash, site, mine} -> { sites }
   POST form {action:'order_paid', id, reference?, proof: picture} -> { orders }
   POST {action:'order_cancel', id}         -> { orders }
   POST {action:'overview'}                 -> account, licences (hint only), free offer, editions (own price and
                                               offer), notices, banners, today
   POST {action:'reveal'}                   -> { keys: { <licence hash>: "XXXXX-..." } }
   POST {action:'free'}                     -> { licence } with its key
   POST {action:'remote'}                   -> { remote | null }: the sign-in of the remote-control page
   POST {action:'recovery', hash, machine}  -> { recovery_code, valid_minutes }

   A laptop session (_os_link.php) may only use LIC_LAPTOP below: overview without licences, computers and
   websites, and reveal only for an order made in that session. Everything else answers 401 confirm_needed.

   Always about the person of the session, never about an id in the request.
   See _licence_api.php. */

require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_licence_api.php';
require_once __DIR__ . '/_licence_orders.php';
guard_cors(['GET', 'POST']);
header('Cache-Control: no-store, private');

$method = $_SERVER['REQUEST_METHOD'] ?? '';
if ($method === 'GET' && !empty($_GET['editions'])) {
    try {
        $pdo = require __DIR__ . '/connection.php';
        guard_rate_limit($pdo, 'licence-editions', 120, 300);
        // The answer depends on the computer that asks: it is never kept in a shared cache (no-store above).
        $device = lo_device($_GET['device'] ?? '');
        $all = lo_everything($pdo, $device, $device === '' ? '' : lo_licence($_GET['licence'] ?? ''));
        oa_tick_later($pdo);
        guard_ok(['enabled' => true] + ($device === '' ? $all : lo_for_computer($all)));
    } catch (Throwable $e) {
        guard_fail(500, 'Editions cannot be loaded right now.', $e);
    }
}
if ($method === 'GET') {
    guard_ok(['enabled' => true]);
}
if ($method !== 'POST') {
    guard_fail(405, 'Method not allowed.');
}

/** Turn a refusal into an answer for the page. Faults of the website itself
    are logged and shown as "try again later", never blamed on the person. */
function lic_refuse(PDO $pdo, array $user, string $what, int $status, array $answer): void
{
    $code    = preg_replace('/[^a-z0-9_]/', '', (string) ($answer['error']['code'] ?? '')) ?? '';
    $message = guard_str($answer['error']['message'] ?? '', 300);
    $forThePerson = ['phone_required', 'email_required', 'sign_in_again', 'account_disabled', 'throttled',
        'free_off', 'free_used', 'free_cap', 'not_live', 'not_yours', 'no_device', 'recovery_off', 'off', 'no_licence', 'no_account'];
    if (!in_array($code, $forThePerson, true) || $message === '') {
        guard_log($pdo, $user, 'licence.service_error', [
            'category' => 'system', 'level' => 'warning',
            'summary'  => 'Licence service refused or did not answer (' . $what . ': ' . ($status ?: 'no answer') . ($code !== '' ? ' ' . $code : '') . ')',
        ]);
        guard_json(503, ['success' => false, 'code' => 'unavailable', 'message' => 'Licences cannot be loaded right now. Please try again in a few minutes.']);
    }
    guard_json($status >= 400 ? $status : 503, ['success' => false, 'code' => $code, 'message' => $message]);
}

/** Only the fields the page shows; the key only where it was asked for. */
function lic_public(array $l): array
{
    $devices = [];
    foreach (is_array($l['devices'] ?? null) ? $l['devices'] : [] as $d) {
        $devices[] = [
            'machine'   => (string) ($d['machine'] ?? ''),
            'name'      => (string) ($d['name'] ?? ''),
            'activated' => $d['activated'] ?? null,
            'last_seen' => $d['last_seen'] ?? null,
            'version'   => (string) ($d['version'] ?? ''),
            'blocked'   => !empty($d['blocked']),
        ];
    }
    return [
        'hash' => (string) ($l['hash'] ?? ''), 'edition' => (string) ($l['edition'] ?? ''),
        'edition_label' => (string) ($l['edition_label'] ?? ''), 'state' => (string) ($l['state'] ?? ''),
        'state_reason' => (string) ($l['state_reason'] ?? ''), 'issued' => $l['issued'] ?? null, 'expires' => $l['expires'] ?? null,
        'max_devices' => (int) ($l['max_devices'] ?? 0), 'credits' => $l['credits'] ?? null, 'credits_monthly' => (int) ($l['credits_monthly'] ?? 0),
        'key_hint' => (string) ($l['key_hint'] ?? ''), 'devices' => $devices,
    ];
}

/** The website list of every licence that has one. */
function lic_sites(PDO $pdo, array $offers, array $licences): array
{
    $plans = array_column($offers, 'plan', 'id');
    $out = [];
    foreach ($licences as $l) {
        $p = $plans[$l['edition'] ?? ''] ?? null;
        if (lic_config() === null && ($p['scan'] ?? '') === 'own') {
            $s = le_sites($pdo, (string) $l['hash']);
            $out[$l['hash']] = ['sites' => $s['sites'], 'used' => count($s['month']), 'max' => (int) $p['sites']];
        }
    }
    return $out;
}

const LIC_LAPTOP = ['overview', 'checkout', 'quote', 'order', 'order_paid', 'reveal'];

try {
    $pdo  = require __DIR__ . '/connection.php';
    $body   = guard_body();
    $action = guard_str(is_scalar($body['action'] ?? null) ? $body['action'] : '', 20);
    if (in_array($action, LIC_LAPTOP, true)) {
        guard_allow_laptop();
    }
    $user   = guard_require_session($pdo);
    $laptop = $user['laptop'] ?? null;
    $who    = lic_person($pdo, (int) $user['id'], $laptop['started'] ?? null);
    if ($who === null) {
        guard_json(403, ['success' => false, 'code' => 'sign_in_again', 'message' => 'Please sign in again.']);
    }
    $person = ['person' => $who['person']];

    // Editions of orders that are still open: they stay on the person's pages, also when hidden from them now.
    $ordered = in_array($action, ['overview', 'checkout'], true)
        ? array_column(array_filter(lo_mine($pdo, (int) $user['id']), static fn ($o) => in_array($o['status'], LO_OPEN, true)), 'edition') : [];

    if ($action === 'overview' && $laptop !== null) {
        guard_rate_limit($pdo, 'licence-overview', 60, 300);
        $all = lo_everything($pdo, '', '', $who['person']);
        guard_ok([
            // Without the computers: only what was bought in this session, so its key can be shown.
            'licences' => array_map(static fn ($l) => ['devices' => []] + lic_public($l), lo_laptop_licences($pdo, $user)),
            'free' => ['available' => false, 'reason' => '', 'message' => '', 'edition_label' => '', 'credits' => null],
            'editions' => lo_keep_theirs($pdo, $all['editions'], array_merge([$laptop['edition']], $ordered)),
            'notices' => $all['notices'], 'banners' => $all['banners'], 'today' => $all['today'],
            'sites' => new stdClass(), 'recovery' => false, 'remote' => false, 'picture_pending' => false, 'fresh_minutes' => 60,
            // The edition of the laptop that opened this page; that laptop knows it.
            'laptop' => true, 'laptop_edition' => $laptop['edition'],
        ] + lo_mine_answer($pdo, $user));
    }

    if ($action === 'overview') {
        guard_rate_limit($pdo, 'licence-overview', 60, 300);
        // "account" makes the account the first time; "licences" answers with the devices.
        [$status, $acc] = lic_call($pdo, 'account', $person + ['name' => $who['name']]);
        if ($status !== 200) {
            lic_refuse($pdo, $user, 'account', $status, $acc);
        }
        [$status, $list] = lic_call($pdo, 'licences', $person + ['reveal' => false]);
        if ($status !== 200) {
            lic_refuse($pdo, $user, 'licences', $status, $list);
        }
        [$status, $cat] = lic_call($pdo, 'catalog');
        $cat = $status === 200 ? $cat : [];
        if (!empty($acc['created']) || !empty($acc['linked'])) {
            guard_log($pdo, $user, 'licence.account', [
                'category' => 'auth', 'target' => ['user', $user['id']],
                'summary'  => !empty($acc['linked']) ? 'Joined to an existing Security OS account' : 'Security OS account created',
            ]);
        }
        lo_settle($pdo, $user, is_array($list['licences'] ?? null) ? $list['licences'] : []);
        $free = is_array($list['free'] ?? null) ? $list['free'] : ($acc['free'] ?? []);
        $licences = is_array($list['licences'] ?? null) ? $list['licences'] : [];
        $all = lo_everything($pdo, '', '', $who['person']);
        guard_ok([
            'licences' => array_map('lic_public', array_values(is_array($list['licences'] ?? null) ? $list['licences'] : [])),
            'free' => [
                'available' => !empty($free['available']), 'reason' => (string) ($free['reason'] ?? ''),
                'message' => (string) ($free['message'] ?? ''), 'edition_label' => (string) ($free['edition_label'] ?? ''),
                'credits' => $free['credits'] ?? null,
            ],
            'editions' => lo_keep_theirs($pdo, $all['editions'], array_merge($ordered, array_filter(array_column($licences, 'edition'), 'is_string'))),
            'notices' => $all['notices'], 'banners' => $all['banners'], 'today' => $all['today'],
            'sites' => (object) lic_sites($pdo, lo_editions($pdo), $licences),
            'recovery' => !empty($cat['recovery']),
            'remote' => le_web_key() !== '' && lic_keys_on($pdo),
            'picture_pending' => lic_picture_state($pdo, (int) $user['id'])['pending'],
            'fresh_minutes' => (int) ($cat['requires']['fresh_sign_in_minutes'] ?? 60),
        ] + lo_mine_answer($pdo, $user));
    }

    /* The edition in use, for the profile page. Unlike "overview" this never
       makes a licence account for somebody who only opened their profile. */
    if ($action === 'tier') {
        guard_rate_limit($pdo, 'licence-tier', 60, 300);
        [$status, $list] = lic_call($pdo, 'licences', $person + ['reveal' => false]);
        $rank = [];
        foreach (lo_editions($pdo) as $e) {
            $rank[$e['id']] = $e['rank'];
        }
        $best = null;
        $laptops = [];
        foreach ($status === 200 && is_array($list['licences'] ?? null) ? $list['licences'] : [] as $l) {
            if (($l['state'] ?? '') === 'active' && ($best === null || ($rank[$l['edition'] ?? ''] ?? 0) > ($rank[$best['edition'] ?? ''] ?? 0))) {
                $best = $l;
            }
            foreach (($l['state'] ?? '') === 'active' && is_array($l['devices'] ?? null) ? $l['devices'] : [] as $d) {
                if (empty($d['blocked']) && ($d['machine'] ?? '') !== '') {
                    $laptops[$d['machine']] = ['machine' => (string) $d['machine'], 'name' => guard_str($d['name'] ?? '', 80)];
                }
            }
        }
        $open = array_values(array_filter(lo_mine($pdo, (int) $user['id']), static fn ($o) => !in_array($o['status'] ?? '', ['issued', 'cancelled'], true)));
        // An order that waits for the person comes before one that waits for the team.
        usort($open, static fn ($a, $b) => ($b['status'] === 'awaiting_payment') <=> ($a['status'] === 'awaiting_payment'));
        if ($status === 200) {
            lo_settle($pdo, $user, is_array($list['licences'] ?? null) ? $list['licences'] : []);
        }
        guard_ok([
            'edition_label' => $best === null ? null : guard_str($best['edition_label'] ?? '', 120), 'expires' => $best['expires'] ?? null,
            // For the home screen: numbers only, never the key.
            'computers' => $best === null ? 0 : count(array_filter(is_array($best['devices'] ?? null) ? $best['devices'] : [], static fn ($d) => empty($d['blocked']))),
            // The person's own laptops, named on the Spectranox AI page before the plan includes it.
            'laptops' => array_values($laptops),
            'max_devices' => (int) ($best['max_devices'] ?? 0), 'credits' => $best['credits'] ?? null, 'credits_monthly' => (int) ($best['credits_monthly'] ?? 0),
            'order' => $open === [] ? null : ['status' => (string) $open[0]['status'], 'edition_label' => (string) ($open[0]['edition_label'] ?? '')],
            'reached' => $status === 200 || (string) ($list['error']['code'] ?? '') === 'no_account',
        ]);
    }

    /* The conversation page of the person's own laptops. The answer signs a browser
       in to their area, so it is never logged, kept or put in a URL. */
    if ($action === 'remote') {
        guard_rate_limit($pdo, 'licence-remote', 20, 300);
        if (le_web_key() === '' || !lic_keys_on($pdo)) {
            guard_ok(['remote' => null]);
        }
        [$status, $r] = lic_call($pdo, 'remote-token', $person);
        if ($status !== 200) {
            lic_refuse($pdo, $user, 'remote', $status, $r);
        }
        if (empty($r['ok']) || !is_string($r['custom_token'] ?? null) || !is_string($r['uid'] ?? null) || !is_string($r['db'] ?? null)) {
            guard_ok(['remote' => null]);
        }
        guard_log($pdo, $user, 'licence.remote', ['category' => 'security', 'level' => 'notice', 'target' => ['user', $user['id']], 'summary' => 'Opened remote control']);
        guard_ok(['remote' => [
            'uid' => $r['uid'], 'customToken' => $r['custom_token'], 'db' => $r['db'],
            'devices' => array_values(is_array($r['devices'] ?? null) ? $r['devices'] : []),
            'firebase' => ['apiKey' => le_web_key(), 'authDomain' => 'spectranox-os.firebaseapp.com', 'projectId' => 'spectranox-os', 'databaseURL' => $r['db']],
        ]]);
    }

    if ($action === 'picture_sync') {
        guard_rate_limit($pdo, 'licence-picture', 30, 300);
        guard_ok(['state' => lic_picture_sync($pdo, $user, $person)]);
    }

    if ($action === 'site_add' || $action === 'site_remove') {
        guard_rate_limit($pdo, 'licence-site', 60, 900);
        $hash = is_string($body['hash'] ?? null) ? $body['hash'] : '';
        $host = le_host(is_string($body['site'] ?? null) ? $body['site'] : '') ?? guard_fail(422, 'Enter a website address, for example example.com.');
        if (!preg_match('/^[a-f0-9]{32}$/', $hash) || lic_config() !== null) {
            guard_fail(404, 'Licence not found.');
        }
        $add = $action === 'site_add';
        if ($add && empty($body['mine'])) {
            guard_fail(422, 'Confirm that you own this website or have written permission to test it.');
        }
        le_site_change($pdo, (int) $user['id'], $hash, $host, $add);
        guard_log($pdo, $user, 'licence.site', ['category' => 'security', 'level' => 'notice', 'target' => ['user', $user['id']],
            'summary' => $add ? "Added $host to the websites of a licence and confirmed the right to test it" : "Removed $host from the websites of a licence"]);
        $st = $pdo->prepare('SELECT hash, edition_id AS edition FROM licence WHERE user_id = :u');
        $st->execute([':u' => $user['id']]);
        guard_ok(['sites' => (object) lic_sites($pdo, lo_editions($pdo), $st->fetchAll(PDO::FETCH_ASSOC))]);
    }

    if ($action === 'checkout' || $action === 'quote') {
        guard_rate_limit($pdo, 'licence-' . $action, $action === 'quote' ? 30 : 120, 900);
        $want = is_string($body['edition'] ?? null) ? $body['edition'] : '';
        if ($action === 'checkout') {
            // With the person's own price and offer. Hidden from them, it is here only for an order they made.
            $all = lo_everything($pdo, '', '', $who['person']);
            $e = array_column(lo_keep_theirs($pdo, $all['editions'], $ordered), null, 'id')[$want] ?? null;
        } else {
            $e = lo_buy_card($pdo, $who['person'], $want);
        }
        if ($e === null || $e['free']) {
            guard_fail(404, 'This edition is not for sale.');
        }
        if ($action === 'checkout') {
            guard_ok(['edition' => $e, 'notices' => $all['notices'], 'banners' => $all['banners'], 'today' => $all['today'], 'can_pay' => lo_pay($pdo, $user) !== null, 'phone_ok' => !empty($who['person']['phone_verified_at'])] + lo_mine_answer($pdo, $user));
        }
        guard_ok(lo_charge_answer(lo_charge($pdo, (int) $user['id'], $e, $who['person'], lo_offer_id($body['offer'] ?? ''), lo_code($body['coupon'] ?? ''))));
    }

    if ($action === 'order') {
        guard_rate_limit($pdo, 'licence-order', 8, 3600);
        if (empty($who['person']['phone_verified_at'])) {
            guard_json(403, ['success' => false, 'code' => 'phone_required', 'message' => 'Verify your phone number first. The licence is given to that number.']);
        }
        $want = guard_str(is_scalar($body['edition'] ?? null) ? (string) $body['edition'] : '', 40);
        lo_editions($pdo); // the list is brought up to date before the order holds anything
        $pdo->beginTransaction();
        // The person's own row is the lock: two quick clicks make one order.
        $pdo->prepare('SELECT id FROM users WHERE id = :u FOR UPDATE')->execute([':u' => $user['id']]);
        $open = $pdo->prepare("SELECT ref FROM licence_order WHERE user_id = :u AND edition_id = :e AND status IN ('requested','awaiting_payment','payment_reported','paid') LIMIT 1");
        $open->execute([':u' => $user['id'], ':e' => $want]);
        if ($open->fetchColumn()) {
            $pdo->rollBack();
            guard_fail(409, 'You already have an open order for this edition.');
        }
        /* The edition as it is sold to this very person: hidden from them, it cannot be ordered, and
           its price is the one that is theirs. Nothing the page or the link says counts here. */
        $e = lo_buy_card($pdo, $who['person'], $want);
        if ($e === null) {
            $pdo->rollBack();
            guard_fail(422, 'This edition cannot be ordered right now.');
        }
        /* Worked out again here, whatever the page showed: the offer of the link is checked
           (it exists, it is for this edition and this buyer, it runs today, it is lower than
           the normal price) and only that checked price is charged. */
        $offerId = lo_offer_id($body['offer'] ?? '');
        $price = lo_charge($pdo, (int) $user['id'], $e, $who['person'], $offerId, lo_code($body['coupon'] ?? ''), true);
        [$off, $code, $total] = [$price['off'], $price['coupon'], $price['total']];
        $ready = $price['list'] !== null && lo_pay($pdo, $user) !== null; // they can pay at once
        // A page that showed another price, or an offer that is not given after all, asks again first.
        if ($total !== null && isset($body['total']) && (int) $body['total'] !== $total) {
            $pdo->rollBack();
            guard_json(409, ['success' => false, 'code' => 'price_changed', 'message' => 'The price has changed. Check it and try again.']);
        }
        $state = $total === 0 ? 'paid' : ($ready ? 'awaiting_payment' : 'requested');
        $ref = 'SX-' . strtoupper(bin2hex(random_bytes(4)));
        if ($price['offer'] !== null && lic_config() !== null) {
            // Once more with the order's reference, which the Admin Center keeps in its log.
            $price = lo_charge($pdo, (int) $user['id'], $e, $who['person'], $offerId, $code, true, $ref);
            if ($price['total'] !== $total) {
                $pdo->rollBack();
                guard_json(409, ['success' => false, 'code' => 'price_changed', 'message' => 'The price has changed. Check it and try again.']);
            }
        }
        $used = $price['offer']['id'] ?? null;
        $name = $used === null ? '' : $price['offer']['label'] . " ($used)";
        $pdo->prepare('INSERT INTO licence_order (ref, user_id, edition_id, edition_label, price_paise, buyer_note, status, list_paise, discount_paise, coupon_code, offer_id, months, os_session_id) VALUES (:r, :u, :e, :l, :p, :n, :s, :lp, :dp, :cc, :of, :mo, :os)')
            ->execute([':r' => $ref, ':u' => $user['id'], ':e' => $e['id'], ':l' => $e['label'], ':p' => $total, ':lp' => $price['list'], ':dp' => $off, ':cc' => $code, ':of' => $used, ':mo' => $e['months'], ':os' => $laptop['id'] ?? null, ':n' => trim(guard_str($body['note'] ?? '', 500)), ':s' => $state]);
        $oid = (int) $pdo->lastInsertId();
        $pdo->commit();
        guard_log($pdo, $user, 'licence.order', ['category' => 'client', 'target' => ['licence_order', $oid], 'summary' => "Ordered {$e['label']} ($ref)" . ($code === '' ? '' : " with coupon $code") . ($used === null ? '' : " with the offer $name")]);
        lo_tell_team("New Security OS order $ref", "Order:   $ref\nEdition: {$e['label']}\nName:    {$user['name']}\nEmail:   {$user['email']}" . ($code === '' ? '' : "\nCoupon:  $code") . ($used === null ? '' : "\nOffer:   $name") . "\n\n" . ($state === 'paid' ? 'Nothing to pay with this coupon. Issue the licence.' : ($ready ? 'The payment details were shown. The order moves to "Check payment" when they report the payment.' : 'Open Licence orders in the panel to send the payment details.')) . "\n");
        guard_ok(lo_mine_answer($pdo, $user));
    }

    if ($action === 'order_paid' || $action === 'order_cancel') {
        guard_rate_limit($pdo, 'licence-order-step', 20, 3600);
        $st = $pdo->prepare('SELECT id, ref, edition_label, status, pay_proof FROM licence_order WHERE id = :i AND user_id = :u');
        $st->execute([':i' => (int) ($body['id'] ?? 0), ':u' => $user['id']]);
        $o = $st->fetch(PDO::FETCH_ASSOC);
        if (!$o) {
            guard_fail(404, 'Order not found.');
        }
        if ($action === 'order_paid') {
            if ($o['status'] !== 'awaiting_payment') {
                guard_fail(409, 'This order has moved on in the meantime. Reload the page.');
            }
            $file = $_FILES['proof'] ?? null;
            if (!is_array($file) || is_array($file['name'] ?? null)) {
                guard_fail(422, 'Add the screenshot of your payment.');
            }
            guard_upload_require($file, LO_IMAGES, LO_IMAGE_MAX);
            // One payment, one order: a screenshot already sent for another order is refused.
            $sha  = (string) hash_file('sha256', (string) $file['tmp_name']);
            $used = $pdo->prepare('SELECT ref FROM licence_order WHERE pay_proof_sha = :h AND id <> :i LIMIT 1');
            $used->execute([':h' => $sha, ':i' => $o['id']]);
            if ($used->fetchColumn()) {
                guard_log($pdo, $user, 'licence.proof_reused', ['category' => 'security', 'level' => 'warning', 'target' => ['licence_order', $o['id']], 'summary' => "Sent a payment screenshot for {$o['ref']} that was already used for another order"]);
                guard_fail(409, 'This screenshot was already used for another order. Upload the one for this payment.');
            }
            $proof = lo_keep_image($pdo, $file);
            $done  = lo_step($pdo, (int) $o['id'], ['awaiting_payment'], 'payment_reported', [
                'pay_reference' => trim(guard_str($body['reference'] ?? '', 120)), 'pay_proof' => $proof, 'pay_proof_sha' => $sha, 'team_note' => '']);
            lo_drop_image($done ? (string) $o['pay_proof'] : $proof);
        } else {
            $done = lo_step($pdo, (int) $o['id'], ['requested', 'awaiting_payment'], 'cancelled');
        }
        if (!$done) {
            guard_fail(409, 'This order has moved on in the meantime. Reload the page.');
        }
        $say = $action === 'order_paid' ? 'Payment screenshot sent for' : 'Buyer cancelled';
        guard_log($pdo, $user, 'licence.' . $action, ['category' => 'client', 'target' => ['licence_order', $o['id']], 'summary' => "$say order {$o['ref']}"]);
        lo_tell_team("$say Security OS order {$o['ref']}", "$say {$o['ref']} ({$o['edition_label']})\nName:  {$user['name']}\nEmail: {$user['email']}\n");
        guard_ok(lo_mine_answer($pdo, $user));
    }

    if ($action === 'reveal') {
        guard_rate_limit($pdo, 'licence-reveal', 12, 900);
        if ($laptop !== null) {
            $keys = array_column(lo_laptop_licences($pdo, $user), 'key', 'hash');
            if ($keys === []) {
                guard_confirm_needed();
            }
            guard_log($pdo, $user, 'licence.key_shown', [
                'category' => 'security', 'target' => ['user', $user['id']], 'summary' => 'Security OS licence key shown to its buyer in the laptop session it was ordered in',
            ]);
            guard_ok(['keys' => (object) $keys]);
        }
        [$status, $list] = lic_call($pdo, 'licences', $person + ['reveal' => true]);
        if ($status !== 200) {
            lic_refuse($pdo, $user, 'reveal', $status, $list);
        }
        $keys = [];
        foreach ($list['licences'] ?? [] as $l) {
            if (!empty($l['key']) && !empty($l['hash'])) {
                $keys[(string) $l['hash']] = (string) $l['key'];
            }
        }
        guard_log($pdo, $user, 'licence.key_shown', [
            'category' => 'security', 'target' => ['user', $user['id']], 'summary' => 'Security OS licence key shown to its owner',
        ]);
        guard_ok(['keys' => (object) $keys]);
    }

    if ($action === 'free') {
        guard_rate_limit($pdo, 'licence-free', 6, 900);
        [$status, $r] = lic_call($pdo, 'free', $person + ['name' => $who['name']]);
        if ($status !== 200 || !is_array($r['licence'] ?? null)) {
            lic_refuse($pdo, $user, 'free', $status, $r);
        }
        if (!empty($r['issued'])) {
            guard_log($pdo, $user, 'licence.free_issued', [
                'category' => 'security', 'target' => ['user', $user['id']], 'summary' => 'Security OS ' . guard_str($r['licence']['edition_label'] ?? 'free', 60) . ' licence given',
            ]);
        }
        guard_ok(['licence' => lic_public($r['licence']), 'key' => (string) ($r['licence']['key'] ?? ''), 'issued' => !empty($r['issued'])]);
    }

    if ($action === 'recovery') {
        $hash    = guard_str(is_scalar($body['hash'] ?? null) ? $body['hash'] : '', 64);
        $machine = guard_str(is_scalar($body['machine'] ?? null) ? $body['machine'] : '', 64);
        if (!preg_match('/^[a-f0-9]{32}$/', $hash) || !preg_match('/^[a-f0-9]{8,64}$/', $machine)) {
            guard_fail(422, 'Choose one of your computers.');
        }
        guard_rate_limit($pdo, 'licence-recovery', 8, 900);
        [$status, $r] = lic_call($pdo, 'recovery-code', $person + ['hash' => $hash, 'machine' => $machine]);
        if ($status !== 200 || empty($r['code'])) {
            lic_refuse($pdo, $user, 'recovery', $status, $r);
        }
        guard_log($pdo, $user, 'licence.recovery_code', [
            'category' => 'security', 'level' => 'notice', 'target' => ['user', $user['id']], 'summary' => 'Security OS password recovery code given',
        ]);
        guard_ok(['recovery_code' => (string) $r['code'], 'valid_minutes' => (int) ($r['valid_minutes'] ?? 15)]);
    }

    guard_fail(400, 'Unknown action.');
} catch (LeError $e) {
    if (isset($pdo) && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    guard_json($e->status, ['success' => false, 'code' => $e->slug, 'message' => $e->getMessage()]);
} catch (Throwable $e) {
    if (isset($pdo) && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    guard_fail(500, 'Licences cannot be loaded right now. Please try again.', $e);
}
