<?php
declare(strict_types=1);

/* Security OS orders, for people with the "licences" privilege.

   GET                                             -> { orders, editions, counts, last_pay_note, last_pay_link, pay, can_edit_pay }
   GET ?count=1                                    -> { waiting }, for the menu badge
   POST {action:'edition', edition, price?, for_sale?, max_devices?, model_b?, tokens_m?, scan?, sites?, targets?, months?, extras?, apply?}
        price in rupees, '' = on request; apply = also change the licences already given out
   POST {action:'coupon', code, kind: percent|amount, value, edition, max_uses, once_each, valid_until}
   POST {action:'coupon_switch', code, on} | {action:'coupon_remove', code}
   POST {action:'pay', payee, upi_id, bank_name, account_no, ifsc}   super admin only
   POST {action:'request_payment', id, price, pay_note, pay_link}
   POST form {action:'pay_qr', qr: picture} | {action:'pay_qr_remove'}   super admin only
   POST {action:'confirm_payment', id}
   POST {action:'send_back', id, note}     the screenshot is not right: the buyer sends another
   POST {action:'issued',  id}
   POST {action:'cancel',  id, note}

   POST {action:'issue', id, expires}      make the licence for a paid order; expires YYYY-MM-DD or '' = no end
   GET ?licences=1&q=&page=                 -> { licences, more }; ?licence=<hash> -> { licence } as the licence database has it
   POST {action:'give', email, edition, expires}   a licence without an order
   POST {action:'licence', hash, do, ...}  suspend, resume, revoke, unrevoke, expires, edition, devices, block, unblock
   POST form {action:'connect', file} | {action:'free', on, daily}   super admin only
   POST form {action:'offers_import', file}  the Admin Center's spectranox-offers.json replaces the website's
        copy of the offers -> { offers }. Only while the website is its own licence server.

   See _licence_orders.php and _licence_engine.php. No licence key passes through here. */

require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_licence_api.php';
require_once __DIR__ . '/_licence_orders.php';
guard_cors(['GET', 'POST']);
header('Cache-Control: no-store, private');

try {
    $pdo   = require __DIR__ . '/connection.php';
    $actor = guard_require_privilege($pdo, 'licences');

    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET' && !empty($_GET['count'])) {
        guard_ok(['waiting' => (int) $pdo->query("SELECT COUNT(*) FROM licence_order WHERE status IN ('requested','payment_reported','paid')")->fetchColumn(),
            'need_pay' => ($actor['role'] ?? '') === 'super_admin' && lo_pay($pdo, $actor) === null && (bool) $pdo->query('SELECT 1 FROM licence_edition WHERE for_sale = 1 AND price_paise > 0 LIMIT 1')->fetchColumn()]);
    }
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET' && !empty($_GET['licences'])) {
        $q    = trim(guard_str(is_scalar($_GET['q'] ?? null) ? (string) $_GET['q'] : '', 80));
        $page = max(0, min(1000, (int) ($_GET['page'] ?? 0)));
        $st   = $pdo->prepare("SELECT l.hash, l.edition_id, l.key_hint, l.created, l.source, u.name, u.email, u.phone, o.ref FROM licence l
            LEFT JOIN users u ON u.id = l.user_id LEFT JOIN licence_order o ON o.id = l.order_id
            WHERE :q0 = '' OR u.name LIKE :q1 OR u.email LIKE :q2 OR u.phone LIKE :q3 OR l.key_hint LIKE :q4 OR o.ref LIKE :q5 ORDER BY l.created DESC, l.hash LIMIT 26 OFFSET " . $page * 25);
        // Column by column: joined tables may have different collations on an older database.
        $like = '%' . addcslashes($q, '%_\\') . '%';
        $st->execute([':q0' => $q, ':q1' => $like, ':q2' => $like, ':q3' => $like, ':q4' => $like, ':q5' => $like]);
        $rows = $st->fetchAll(PDO::FETCH_ASSOC);
        guard_ok(['licences' => array_map(static fn ($r) => ['edition_label' => LE_EDITIONS[$r['edition_id']]['label'] ?? $r['edition_id']] + $r, array_slice($rows, 0, 25)), 'more' => count($rows) > 25]);
    }
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET' && !empty($_GET['licence'])) {
        $st = $pdo->prepare('SELECT * FROM licence WHERE hash = :h');
        $st->execute([':h' => is_string($_GET['licence']) ? $_GET['licence'] : '']);
        $l = $st->fetch(PDO::FETCH_ASSOC) ?: guard_fail(404, 'Licence not found.');
        guard_ok(['licence' => le_view($pdo, $l)]);
    }
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
        oa_tick_later($pdo);
        $rows = $pdo->query(
            "SELECT o.*, u.name AS u_name, u.email AS u_email, u.phone AS u_phone, u.contact_verified_at AS u_phone_at, u.company AS u_company
             FROM licence_order o LEFT JOIN users u ON u.id = o.user_id
             ORDER BY FIELD(o.status, 'payment_reported', 'paid', 'requested', 'awaiting_payment', 'issued', 'cancelled'), o.id DESC LIMIT 300"
        )->fetchAll(PDO::FETCH_ASSOC);
        $counts = [];
        foreach ($pdo->query("SELECT status, COUNT(*) AS n FROM licence_order GROUP BY status")->fetchAll(PDO::FETCH_ASSOC) as $c) {
            $counts[$c['status']] = (int) $c['n'];
        }
        $last = $pdo->query("SELECT pay_note, pay_link FROM licence_order WHERE pay_note <> '' ORDER BY updated_at DESC, id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC) ?: [];
        guard_ok([
            'pay' => lo_pay($pdo, $actor), 'can_edit_pay' => ($actor['role'] ?? '') === 'super_admin',
            'enabled' => lic_keys_on($pdo), 'own_server' => lic_config() === null, 'server' => lic_config() === null && ($actor['role'] ?? '') === 'super_admin' ? le_status($pdo) : null, 'orders' => array_map(static fn ($o) => lo_row($o, true) + ['proof_url' => $o['pay_proof'] === '' ? null : guard_file_url($pdo, $actor, 'licence_proof', (int) $o['id'])], $rows), 'counts' => (object) $counts,
            'editions' => lo_editions($pdo), 'coupons' => lo_coupons($pdo),
            // Set while a connected Admin Center keeps the prices: the price fields are for reading only.
            'prices_note' => lo_prices_there($pdo) ? 'Prices are set in the Admin Center, Plans.' : '',
            // The website's own copy of the offers; null while an Admin Center is asked directly.
            'offers' => lic_config() === null ? lo_offers_kept($pdo) : null, 'last_pay_note' => (string) ($last['pay_note'] ?? ''), 'last_pay_link' => (string) ($last['pay_link'] ?? ''),
        ]);
    }
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        guard_fail(405, 'Method not allowed.');
    }

    $body   = guard_body();
    $action = guard_str(is_scalar($body['action'] ?? null) ? (string) $body['action'] : '', 24);

    /* Price and content of one edition. Only what was sent is changed. */
    if ($action === 'edition') {
        $id = is_string($body['edition'] ?? null) ? $body['edition'] : '';
        $all = array_column(lo_editions($pdo), null, 'id');
        $e = $all[$id] ?? guard_fail(404, 'This edition is not in the list.');
        if (lo_prices_there($pdo)) {
            guard_fail(409, 'Prices are set in the Admin Center, Plans.');
        }
        $num = static function (string $k, float $min, float $max, string $say) use ($body) {
            $v = is_scalar($body[$k]) ? str_replace(',', '', trim((string) $body[$k])) : '';
            if (!preg_match('/^\d{1,6}(\.\d{1,2})?$/', $v) || (float) $v < $min || (float) $v > $max) {
                guard_fail(422, $say);
            }
            return (float) $v;
        };
        $set = [];
        $price = $e['price_paise'];
        if (!$e['free'] && array_key_exists('price', $body)) {
            $price = lo_price($body['price']);
            if ($price === false) {
                guard_fail(422, 'Enter the price in rupees, for example 7499, or leave it empty.');
            }
        }
        $sale = !$e['free'] && (array_key_exists('for_sale', $body) ? !empty($body['for_sale']) : $e['for_sale']);
        if ($e['plan'] !== null && lic_config() === null) {
            $p = array_diff_key($e['plan'], ['max_tier' => 1]);
            if (array_key_exists('max_devices', $body)) {
                $p['max_devices'] = (int) $num('max_devices', 1, 1000, 'Enter how many computers, from 1 to 1000.');
            }
            if (array_key_exists('model_b', $body)) {
                $p['model_b'] = $num('model_b', 1.5, 92, 'The largest AI model goes from 1.5 to 92 billion.');
            }
            if (array_key_exists('tokens_m', $body)) {
                $p['tokens_m'] = $num('tokens_m', 0, 100000, 'Enter the online tokens in millions, or 0 for none.');
            }
            if (array_key_exists('months', $body)) {
                $p['months'] = (int) $num('months', 0, 120, 'Choose how long the licence lasts.');
            }
            if (array_key_exists('scan', $body)) {
                $p['scan'] = in_array($body['scan'], ['listed', 'own', 'any'], true) ? $body['scan'] : guard_fail(422, 'Choose what may be scanned.');
            }
            if ($p['scan'] === 'own' && array_key_exists('sites', $body)) {
                $p['sites'] = (int) $num('sites', 1, 1000, 'Enter how many websites a month, from 1 to 1000.');
            }
            if ($p['scan'] === 'own' && $p['sites'] < 1) {
                guard_fail(422, 'Enter how many websites a month, from 1 to 1000.');
            }
            if (array_key_exists('targets', $body)) {
                $p['targets'] = [];
                foreach (array_filter(array_map('trim', preg_split('/[\s,]+/', is_string($body['targets']) ? $body['targets'] : ''))) as $t) {
                    $p['targets'][] = le_target($t) ?? guard_fail(422, guard_str($t, 60) . ' is not a website or network address.');
                }
                $p['targets'] = array_values(array_unique($p['targets']));
                if (count($p['targets']) > 200) {
                    guard_fail(422, 'At most 200 targets.');
                }
            }
            if ($p['scan'] === 'listed' && !$p['targets']) {
                guard_fail(422, 'Add at least one target people may scan.');
            }
            $set['plan'] = (string) json_encode($p);
        }
        if (array_key_exists('extras', $body)) {
            $x = array_values(array_filter(array_map(static fn ($t) => guard_str($t, 120), preg_split('/\R/', is_string($body['extras']) ? $body['extras'] : ''))));
            if (count($x) > 12) {
                guard_fail(422, 'At most 12 extra features.');
            }
            foreach ($x as $t) {
                if (($why = oa_os_refuses($t)) !== '') {
                    guard_fail(422, "The line “{$t}” cannot be shown on the laptop: $why.");
                }
            }
            $set['extras'] = (string) json_encode($x, JSON_UNESCAPED_UNICODE);
        }
        $set += ['price_paise' => $price, 'for_sale' => $sale ? 1 : 0];
        $pdo->prepare('UPDATE licence_edition SET ' . implode(', ', array_map(static fn ($k) => "$k = :$k", array_keys($set))) . ' WHERE edition_id = :id')->execute($set + ['id' => $id]);
        $editions = lo_editions($pdo, true);
        guard_log($pdo, $actor, 'licence.edition', ['category' => 'settings', 'level' => 'notice',
            'summary' => "Changed {$e['label']}: " . ($e['free'] ? 'free' : ($price === null ? 'price on request' : 'Rs ' . number_format($price / 100, 2)) . ($sale ? '' : ', not for sale'))]);
        $changed = 0;
        $warn = '';
        if (!empty($body['apply']) && lic_config() === null && le_ready($pdo)) {
            try {
                $changed = le_apply_plan($pdo, $id);
            } catch (LeError $x) {
                $warn = 'Saved, but the licences already given out could not be changed: ' . $x->getMessage() . ' Try again.';
            }
        }
        guard_ok(['editions' => $editions, 'changed' => $changed, 'warning' => $warn]);
    }

    if ($action === 'coupon') {
        $code = lo_code($body['code'] ?? '');
        if (!preg_match('/^[A-Z0-9][A-Z0-9_-]{2,29}$/', $code)) {
            guard_fail(422, 'A code has 3 to 30 letters and digits, for example WELCOME10.');
        }
        $kind = ($body['kind'] ?? '') === 'amount' ? 'amount' : 'percent';
        $v = trim(is_scalar($body['value'] ?? null) ? (string) $body['value'] : '');
        $value = $kind === 'amount' ? lo_price($v) : (preg_match('/^\d{1,3}$/', $v) && (int) $v >= 1 && (int) $v <= 100 ? (int) $v : null);
        if (!$value) {
            guard_fail(422, $kind === 'amount' ? 'Enter how many rupees it takes off.' : 'Enter a percentage from 1 to 100.');
        }
        $edition = is_string($body['edition'] ?? null) ? $body['edition'] : '';
        if ($edition !== '' && !in_array($edition, array_column(array_filter(lo_editions($pdo), static fn ($x) => !$x['free']), 'id'), true)) {
            guard_fail(422, 'Choose an edition people buy.');
        }
        $max = filter_var(($body['max_uses'] ?? '') === '' ? 0 : $body['max_uses'], FILTER_VALIDATE_INT, ['options' => ['min_range' => 0, 'max_range' => 1000000]]);
        if ($max === false) {
            guard_fail(422, 'Enter how many times it can be used, or leave it empty.');
        }
        try {
            $pdo->prepare('INSERT INTO licence_coupon (code, kind, value, edition_id, max_uses, once_each, valid_until, created_by) VALUES (:c, :k, :v, :e, :m, :o, :u, :by)')
                ->execute([':c' => $code, ':k' => $kind, ':v' => $value, ':e' => $edition, ':m' => $max, ':o' => empty($body['once_each']) ? 0 : 1, ':u' => le_date($body['valid_until'] ?? ''), ':by' => (string) $actor['name']]);
        } catch (PDOException $x) {
            if ((string) $x->getCode() === '23000') {
                guard_fail(409, 'This code exists already.');
            }
            throw $x;
        }
        guard_log($pdo, $actor, 'licence.coupon', ['category' => 'settings', 'level' => 'notice', 'summary' => "Made the coupon $code: " . ($kind === 'percent' ? "$value%" : 'Rs ' . number_format($value / 100, 2)) . ' off']);
        guard_ok(['coupons' => lo_coupons($pdo)]);
    }
    if ($action === 'coupon_switch' || $action === 'coupon_remove') {
        $code = lo_code($body['code'] ?? '');
        if ($action === 'coupon_switch') {
            $st = $pdo->prepare('UPDATE licence_coupon SET active = :a WHERE code = :c');
            $st->execute([':a' => empty($body['on']) ? 0 : 1, ':c' => $code]);
            $say = empty($body['on']) ? 'Switched off' : 'Switched on';
        } else {
            $st = $pdo->prepare('SELECT 1 FROM licence_order WHERE coupon_code = :c LIMIT 1');
            $st->execute([':c' => $code]);
            if ($st->fetchColumn()) {
                guard_fail(409, 'This code was used, so it stays in the list. Switch it off instead.');
            }
            $pdo->prepare('DELETE FROM licence_coupon WHERE code = :c')->execute([':c' => $code]);
            $say = 'Deleted';
        }
        guard_log($pdo, $actor, 'licence.coupon', ['category' => 'settings', 'level' => 'notice', 'summary' => "$say the coupon $code"]);
        guard_ok(['coupons' => lo_coupons($pdo)]);
    }

    /* Where the money goes: a super admin only, whatever else is delegated. */
    if (in_array($action, ['pay', 'pay_qr', 'pay_qr_remove'], true) && ($actor['role'] ?? '') !== 'super_admin') {
        guard_fail(403, 'Only a super admin can change where people pay.');
    }
    if ($action === 'pay_qr' || $action === 'pay_qr_remove') {
        $new = '';
        if ($action === 'pay_qr') {
            $file = $_FILES['qr'] ?? null;
            if (!is_array($file) || is_array($file['name'] ?? null)) {
                guard_fail(422, 'Choose the picture of your QR code.');
            }
            $new = lo_keep_image($pdo, $file);
        }
        $old = (string) $pdo->query('SELECT qr_path FROM licence_pay WHERE id = 1')->fetchColumn();
        $pdo->prepare('INSERT INTO licence_pay (id, qr_path, updated_by) VALUES (1, :q, :by) ON DUPLICATE KEY UPDATE qr_path = VALUES(qr_path), updated_by = VALUES(updated_by)')
            ->execute([':q' => $new, ':by' => (string) $actor['name']]);
        lo_drop_image($old);
        guard_log($pdo, $actor, 'licence.pay_details', ['category' => 'security', 'level' => 'warning', 'summary' => $new === '' ? 'Removed the QR code for licence payments' : 'Changed the QR code for licence payments']);
        lo_open_waiting($pdo);
        guard_ok(['pay' => lo_pay($pdo, $actor)]);
    }
    if ($action === 'pay') {
        $f = static fn (string $k, int $n) => trim(guard_str(is_scalar($body[$k] ?? null) ? (string) $body[$k] : '', $n));
        $v = ['payee' => $f('payee', 120), 'upi_id' => $f('upi_id', 120), 'bank_name' => $f('bank_name', 120),
            'account_no' => str_replace(' ', '', $f('account_no', 40)), 'ifsc' => strtoupper(str_replace(' ', '', $f('ifsc', 20)))];
        if ($v['upi_id'] !== '' && !preg_match('/^[A-Za-z0-9._-]{2,60}@[A-Za-z][A-Za-z0-9]{1,40}$/', $v['upi_id'])) {
            guard_fail(422, 'The UPI ID looks like name@bank.');
        }
        if ($v['account_no'] !== '' && !preg_match('/^\d{6,20}$/', $v['account_no'])) {
            guard_fail(422, 'The account number has digits only.');
        }
        if (($v['account_no'] === '') !== ($v['ifsc'] === '')) {
            guard_fail(422, 'Enter both the account number and the IFSC code, or leave both empty.');
        }
        if ($v['ifsc'] !== '' && !preg_match('/^[A-Z]{4}0[A-Z0-9]{6}$/', $v['ifsc'])) {
            guard_fail(422, 'The IFSC code has 11 characters, for example ABCD0123456.');
        }
        if (($v['upi_id'] !== '' || $v['account_no'] !== '') && $v['payee'] === '') {
            guard_fail(422, 'Enter the account holder name.');
        }
        $pdo->prepare('INSERT INTO licence_pay (id, payee, upi_id, bank_name, account_no, ifsc, updated_by) VALUES (1, :payee, :upi_id, :bank_name, :account_no, :ifsc, :by)
                ON DUPLICATE KEY UPDATE payee = VALUES(payee), upi_id = VALUES(upi_id), bank_name = VALUES(bank_name), account_no = VALUES(account_no), ifsc = VALUES(ifsc), updated_by = VALUES(updated_by)')
            ->execute([':payee' => $v['payee'], ':upi_id' => $v['upi_id'], ':bank_name' => $v['bank_name'], ':account_no' => $v['account_no'], ':ifsc' => $v['ifsc'], ':by' => (string) $actor['name']]);
        guard_log($pdo, $actor, 'licence.pay_details', ['category' => 'security', 'level' => 'warning', 'summary' => 'Changed where people pay for licences (UPI ' . ($v['upi_id'] === '' ? 'none' : 'set') . ', bank account ' . ($v['account_no'] === '' ? 'none' : 'ending ' . substr($v['account_no'], -4)) . ')']);
        lo_open_waiting($pdo);
        guard_ok(['pay' => lo_pay($pdo, $actor)]);
    }

    /* The offers of the Admin Center, from its file. The file names no person: device ids,
       licence ids, prices and days only. It replaces everything kept here before. */
    if ($action === 'offers_import') {
        guard_rate_limit($pdo, 'licence-offers-import', 30, 900);
        if (lic_config() !== null) {
            guard_fail(409, 'This website asks the Admin Center for the offers itself. There is nothing to upload.');
        }
        $f = $_FILES['file'] ?? null;
        if (!is_array($f) || is_array($f['name'] ?? null) || ($f['error'] ?? 1) !== UPLOAD_ERR_OK || (int) $f['size'] > 2 * 1048576 || !is_uploaded_file((string) $f['tmp_name'])) {
            guard_fail(422, 'Choose the offers file from the Admin Center (spectranox-offers.json).');
        }
        $n = le_offers_import($pdo, (string) file_get_contents((string) $f['tmp_name']));
        guard_log($pdo, $actor, 'licence.offers', ['category' => 'settings', 'level' => 'notice', 'summary' => $n === 0 ? 'Uploaded the offers file: no offer is running' : "Uploaded the offers file: $n " . ($n === 1 ? 'offer' : 'offers')]);
        guard_ok(['offers' => lo_offers_kept($pdo), 'count' => $n]);
    }

    if (in_array($action, ['connect', 'free'], true)) {
        if (($actor['role'] ?? '') !== 'super_admin') {
            guard_fail(403, 'Only a super admin can change the licence server.');
        }
        if ($action === 'connect') {
            guard_rate_limit($pdo, 'licence-connect', 10, 900);
            $f = $_FILES['file'] ?? null;
            if (!is_array($f) || is_array($f['name'] ?? null) || ($f['error'] ?? 1) !== UPLOAD_ERR_OK || (int) $f['size'] > 20000 || !is_uploaded_file((string) $f['tmp_name'])) {
                guard_fail(422, 'Choose the service-account file from Firebase (a small .json file).');
            }
            $server = le_connect($pdo, (string) file_get_contents((string) $f['tmp_name']));
            guard_log($pdo, $actor, 'licence.server', ['category' => 'security', 'level' => 'warning', 'summary' => 'Connected the licence server']);
        } else {
            $daily = filter_var($body['daily'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 100000]]);
            if ($daily === false) {
                guard_fail(422, 'Enter how many free licences a day, at least 1.');
            }
            $pdo->prepare('INSERT INTO licence_engine (id, free_on, free_daily) VALUES (1, :f, :d) ON DUPLICATE KEY UPDATE free_on = VALUES(free_on), free_daily = VALUES(free_daily)')
                ->execute([':f' => empty($body['on']) ? 0 : 1, ':d' => $daily]);
            guard_log($pdo, $actor, 'licence.free', ['category' => 'settings', 'level' => 'notice', 'summary' => 'Free licences ' . (empty($body['on']) ? 'off' : "on, up to $daily a day")]);
            $server = le_status($pdo);
        }
        lo_editions($pdo, true);
        guard_ok(['server' => $server, 'enabled' => lic_keys_on($pdo), 'editions' => lo_editions($pdo)]);
    }
    if (in_array($action, ['issue', 'give', 'licence'], true) && (lic_config() !== null || !le_ready($pdo))) {
        guard_fail(409, 'The licence server is not connected on this website.');
    }
    if ($action === 'give') {
        guard_rate_limit($pdo, 'licence-give', 60, 3600);
        $st = $pdo->prepare('SELECT id, name FROM users WHERE email = :e AND disabled_at IS NULL');
        $st->execute([':e' => trim(guard_str(is_scalar($body['email'] ?? null) ? (string) $body['email'] : '', 190))]);
        $u = $st->fetch(PDO::FETCH_ASSOC) ?: guard_fail(404, 'Nobody has registered with this e-mail address.');
        $edition = is_string($body['edition'] ?? null) ? $body['edition'] : '';
        $until   = le_date($body['expires'] ?? '');
        $pdo->beginTransaction();
        le_issue($pdo, (int) $u['id'], $edition, $until, 'team');
        $pdo->commit();
        guard_log($pdo, $actor, 'licence.given', ['category' => 'security', 'level' => 'notice', 'target' => ['user', $u['id']], 'summary' => 'Gave ' . LE_EDITIONS[$edition]['label'] . " to {$u['name']}" . ($until ? " until $until" : '')]);
        guard_ok();
    }
    if ($action === 'licence') {
        $st = $pdo->prepare('SELECT * FROM licence WHERE hash = :h');
        $st->execute([':h' => is_string($body['hash'] ?? null) ? $body['hash'] : '']);
        $l = $st->fetch(PDO::FETCH_ASSOC) ?: guard_fail(404, 'Licence not found.');
        $did = le_change($pdo, $l['hash'], is_string($body['do'] ?? null) ? $body['do'] : '', $body);
        guard_log($pdo, $actor, 'licence.changed', ['category' => 'security', 'level' => 'notice', 'target' => ['user', $l['user_id']], 'summary' => "$did the licence ending {$l['key_hint']}"]);
        $st->execute([':h' => $l['hash']]);
        guard_ok(['licence' => le_view($pdo, $st->fetch(PDO::FETCH_ASSOC))]);
    }

    $id = (int) ($body['id'] ?? 0);
    $st = $pdo->prepare("SELECT o.*, u.id AS u_ok FROM licence_order o LEFT JOIN users u ON u.id = o.user_id WHERE o.id = :i");
    $st->execute([':i' => $id]);
    $o = $st->fetch(PDO::FETCH_ASSOC);
    if (!$o) {
        guard_fail(404, 'Order not found.');
    }
    $by = ['handled_by' => (string) $actor['name']];

    switch ($action) {
        case 'request_payment':
            $price = lo_price($body['price'] ?? '');
            $note  = trim(guard_str($body['pay_note'] ?? '', 1000));
            $link  = trim(guard_str($body['pay_link'] ?? '', 500));
            if ($price === null || $price === false) {
                guard_fail(422, 'Enter the price in rupees, for example 4999.');
            }
            if ($link !== '' && (!filter_var($link, FILTER_VALIDATE_URL) || !preg_match('#^https://#i', $link))) {
                guard_fail(422, 'The payment link must start with https://');
            }
            if ($note === '' && $link === '' && lo_pay($pdo, $actor) === null) {
                guard_fail(422, 'Write how to pay, or save your QR code first.');
            }
            /* Where the money goes is a super admin's decision, here as for the
               QR code: anybody else keeps the words and link already there. */
            if (($actor['role'] ?? '') !== 'super_admin' && (($link !== '' && $link !== (string) $o['pay_link']) || ($note !== '' && $note !== (string) $o['pay_note']))) {
                guard_log($pdo, $actor, 'licence.pay_details_denied', ['category' => 'security', 'level' => 'warning', 'target' => ['licence_order', $id],
                    'summary' => 'Tried to change how order ' . $o['ref'] . ' is paid without super admin rights']);
                guard_fail(403, 'Only a super admin can add a payment link or payment instructions. Leave both empty to use the saved QR code.');
            }
            if ($link !== '') {
                guard_log($pdo, $actor, 'licence.pay_link', ['category' => 'security', 'level' => 'notice', 'target' => ['licence_order', $id],
                    'summary' => 'Payment link to ' . parse_url($link, PHP_URL_HOST) . ' set on order ' . $o['ref']]);
            }
            $done = lo_step($pdo, $id, ['requested', 'awaiting_payment'], 'awaiting_payment', ['price_paise' => $price, 'pay_note' => $note, 'pay_link' => $link] + $by
                // A price typed by hand replaces the one the coupon was taken off.
                + ($price === (int) $o['price_paise'] ? [] : ['list_paise' => $price, 'discount_paise' => 0]));
            $say  = 'Payment details sent for';
            break;
        case 'confirm_payment':
            $done = lo_step($pdo, $id, ['awaiting_payment', 'payment_reported'], 'paid', $by);
            $say  = 'Payment confirmed for';
            break;
        case 'send_back':
            $why = trim(guard_str($body['note'] ?? '', 500));
            if ($why === '') {
                guard_fail(422, 'Write what is wrong, so the buyer knows what to send.');
            }
            $done = lo_step($pdo, $id, ['payment_reported'], 'awaiting_payment', ['team_note' => $why] + $by);
            $say  = 'Asked for another payment screenshot for';
            break;
        case 'issue':
            $until = le_date($body['expires'] ?? '');
            if ($o['u_ok'] === null) {
                guard_fail(409, 'This user no longer exists.');
            }
            $pdo->beginTransaction();
            // The step comes first: it locks the order, so two clicks make one licence.
            $done = lo_step($pdo, $id, ['paid'], 'issued', $by);
            if ($done) {
                le_issue($pdo, (int) $o['user_id'], (string) $o['edition_id'], $until, 'order', $id);
            }
            $pdo->commit();
            $say = 'Licence issued' . ($until ? " until $until" : '') . ' for';
            break;
        case 'issued':
            if (lic_config() === null) {
                guard_fail(409, 'Use "Issue licence", so the user really gets a key.');
            }
            $done = lo_step($pdo, $id, ['paid'], 'issued', $by);
            $say  = 'Licence marked as issued for';
            break;
        case 'cancel':
            $done = lo_step($pdo, $id, LO_OPEN, 'cancelled', ['team_note' => trim(guard_str($body['note'] ?? '', 500))] + $by);
            $say  = 'Cancelled';
            break;
        default:
            guard_fail(400, 'Unknown action.');
    }
    if (!$done) {
        guard_fail(409, 'This order has moved on in the meantime. Reload the list.');
    }
    guard_log($pdo, $actor, 'licence.order_' . $action, ['category' => 'client', 'level' => 'notice', 'target' => ['licence_order', $id], 'summary' => "$say order {$o['ref']} ({$o['edition_label']})"]);
    guard_ok();
} catch (LeError $e) {
    if (isset($pdo) && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    guard_fail($e->status, $e->getMessage());
} catch (Throwable $e) {
    if (isset($pdo) && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    guard_fail(500, 'Orders cannot be loaded right now. Please try again.', $e);
}
