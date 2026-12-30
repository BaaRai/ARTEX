<?php
// Seeds / removes the clearly named test rows for the offers test (local XAMPP database only).
$_SERVER['HTTP_HOST'] = 'localhost';
$pdo = require 'C:/xampp/htdocs/spectranox/api/connection.php';
$mode = $argv[1] ?? '';
$lic = str_repeat('a', 24) . 'deadbeef';          // test licence id of buyer A
$dev = '0123456789abcdef01234567';                // test device id
if ($mode === 'seed') {
    $tokens = [];
    foreach (['a' => ['user', null], 'b' => ['user', null], 'c' => ['admin', '["licences"]']] as $k => [$role, $priv]) {
        $email = "zz-offer-test-$k@example.invalid";
        $pdo->prepare('DELETE FROM users WHERE email = :e')->execute([':e' => $email]);
        $pdo->prepare("INSERT INTO users (name, email, password, role, privileges, phone, contact_verified_at, email_verified_at) VALUES (:n, :e, :p, :r, :pv, :ph, NOW(), NOW())")
            ->execute([':n' => 'ZZ OFFER TEST ' . strtoupper($k), ':e' => $email, ':p' => password_hash(bin2hex(random_bytes(24)), PASSWORD_DEFAULT), ':r' => $role, ':pv' => $priv, ':ph' => '+91990000000' . (ord($k) - 96)]);
        $id = (int) $pdo->lastInsertId();
        $tok = bin2hex(random_bytes(32));
        $pdo->prepare('UPDATE users SET session_id = :t, session_created_at = NOW(), session_last_seen = NOW() WHERE id = :i')->execute([':t' => hash('sha256', $tok), ':i' => $id]);
        $tokens[$k] = ['id' => $id, 'token' => $tok];
    }
    $pdo->prepare("INSERT INTO licence (hash, user_id, edition_id, key_box, key_hint, created, source) VALUES (:h, :u, 'student', 'ZZ-OFFER-TEST', 'ZTEST', :c, 'zztest')")
        ->execute([':h' => $lic, ':u' => $tokens['a']['id'], ':c' => gmdate('Y-m-d\TH:i:s\Z')]);
    $pdo->exec("INSERT INTO licence_coupon (code, kind, value, edition_id, max_uses, once_each, active, created_by) VALUES ('ZZTEST10', 'percent', 10, '', 0, 1, 1, 'ZZ OFFER TEST'), ('ZZTEST50', 'percent', 50, '', 0, 1, 1, 'ZZ OFFER TEST')");
    file_put_contents(__DIR__ . '/tokens.json', json_encode($tokens));
    $d = static fn (string $m) => (new DateTimeImmutable($m, new DateTimeZone('Asia/Kolkata')))->format('Y-m-d');
    $file = ['format' => 1, 'made' => gmdate('c'), 'today' => $d('now'), 'timezone_minutes' => 330, 'prices' => ['security' => 749900, 'enterprise' => 1649900], 'offers' => [
        ['id' => 'zz-test-global', 'label' => 'ZZ Test New Year offer', 'price_paise' => 499900, 'scope' => 'all', 'ends' => $d('+5 days'), 'edition' => 'security', 'starts' => $d('-1 day')],
        ['id' => 'zz-test-expired', 'label' => 'ZZ Test old offer', 'price_paise' => 399900, 'scope' => 'all', 'ends' => $d('-1 day'), 'edition' => 'security', 'starts' => null],
        ['id' => 'zz-test-future', 'label' => 'ZZ Test later offer', 'price_paise' => 299900, 'scope' => 'all', 'edition' => 'security', 'starts' => $d('+1 day'), 'ends' => null],
        ['id' => 'zz-test-ent', 'label' => 'ZZ Test Ultimate offer', 'price_paise' => 1299900, 'scope' => 'all', 'edition' => 'enterprise', 'starts' => null, 'ends' => null],
        ['id' => 'zz-test-notlower', 'label' => 'ZZ Test not lower', 'price_paise' => 749900, 'scope' => 'all', 'edition' => 'security', 'starts' => null, 'ends' => null],
    ]];
    file_put_contents(__DIR__ . '/zz-test-offers-global.json', json_encode($file, JSON_PRETTY_PRINT));
    $file['offers'][] = ['id' => 'zz-test-personal', 'label' => 'ZZ Test offer for you', 'price_paise' => 449900, 'scope' => 'user', 'edition' => 'security', 'starts' => null, 'ends' => $d('+2 days'), 'devices' => [$dev], 'licences' => [$lic]];
    file_put_contents(__DIR__ . '/zz-test-offers-personal.json', json_encode($file, JSON_PRETTY_PRINT));
    $file['offers'][0]['price_paise'] = '4999';
    file_put_contents(__DIR__ . '/zz-test-offers-broken.json', json_encode($file));
    echo "seeded users ", json_encode(array_column($tokens, 'id')), "\n";
} elseif ($mode === 'clean') {
    $ids = $pdo->query("SELECT id FROM users WHERE email LIKE 'zz-offer-test-%@example.invalid'")->fetchAll(PDO::FETCH_COLUMN);
    $in = $ids ? implode(',', array_map('intval', $ids)) : '0';
    foreach ([
        "DELETE FROM licence_order WHERE user_id IN ($in)", "DELETE FROM licence WHERE source = 'zztest'", "DELETE FROM licence_coupon WHERE code LIKE 'ZZTEST%'",
        "DELETE FROM licence_offer WHERE id LIKE 'zz-test-%'",
        "DELETE FROM activity_log WHERE user_id IN ($in) OR user_email LIKE 'zz-offer-test-%'", "DELETE FROM web_log WHERE user_id IN ($in) OR user_email LIKE 'zz-offer-test-%'",
        "DELETE FROM security_event WHERE user_id IN ($in) OR user_email LIKE 'zz-offer-test-%' OR (user_agent LIKE 'curl/%' AND path LIKE '%security-os.php?editions=1&device=\\%27\\%20OR\\%201=1')",
        "DELETE FROM rate_limit WHERE bucket LIKE 'licence-%'", "DELETE FROM users WHERE id IN ($in)",
    ] as $q) { echo $q, ' -> ', $pdo->exec($q), "\n"; }
    echo "user ids were: $in\n";
} 
