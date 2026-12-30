<?php
declare(strict_types=1);

/* Security operations (portal, Security). 2026-12-24.
     GET ?view=overview | events | blocks | web | errors | settings
     GET ?view=events|web&export=csv
     POST action=state | block | lift | settings | test_code
   Needs the privilege "security"; the settings need a super admin. */

require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_codes.php';
guard_cors(['GET', 'POST']);
$pdo   = require __DIR__ . '/connection.php';
$user  = guard_require_privilege($pdo, 'security');
$super = ($user['role'] ?? '') === 'super_admin';
$me    = (string) ($user['email'] ?? '');

const SO_SEVERITY = [1 => 'low', 2 => 'medium', 3 => 'high', 4 => 'critical'];
const SO_NUMBERS  = ['web_log_days' => [1, 365], 'visit_days' => [30, 1095], 'event_days' => [30, 1095], 'flood' => [60, 5000]];
const SO_SWITCHES = ['protect', 'auto_block', 'web_log', 'alert_mail', 'team_two_step'];

/** An address or a range, in the form the shield stores. */
function so_ip(string $raw): ?string
{
    $one = explode('/', trim($raw))[0];
    return filter_var($one, FILTER_VALIDATE_IP) ? guard_ip_key($one) : null;
}

function so_csv(string $name, array $head, iterable $rows): never
{
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . $name . '-' . date('Y-m-d') . '.csv"');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    $out = fopen('php://output', 'w');
    fwrite($out, "\xEF\xBB\xBF");
    fputcsv($out, $head);
    foreach ($rows as $r) {
        // A cell starting with = + - @ would run as a formula in a spreadsheet.
        fputcsv($out, array_map(static fn ($v) => preg_match('/^[=+\-@\t\r]/', (string) $v) ? "'" . $v : $v, array_values($r)));
    }
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
    $view = guard_str($_GET['view'] ?? 'overview', 12);
    $where = [];
    $p = [];
    $q = guard_str($_GET['q'] ?? '', 120);
    $like = '%' . addcslashes($q, '%_\\') . '%';
    foreach (['from' => '>=', 'to' => '<='] as $k => $op) {
        $d = guard_str($_GET[$k] ?? '', 10);
        if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $d)) {
            $where[] = ($view === 'web' ? 'at' : 'last_at') . " $op :$k";
            $p[":$k"] = $d . ($k === 'from' ? ' 00:00:00' : ' 23:59:59');
        }
    }
    $per  = 30;
    $page = max(1, min(100000, (int) ($_GET['page'] ?? 1)));
    $csv  = ($_GET['export'] ?? '') === 'csv';

    if ($view === 'events' || $view === 'web') {
        if ($view === 'events') {
            $state = guard_str($_GET['state'] ?? '', 12);
            if (in_array($state, ['open', 'done', 'false_alarm', 'noted'], true)) {
                $where[] = 'state = :state';
                $p[':state'] = $state;
            }
            $sev = array_search(guard_str($_GET['severity'] ?? '', 10), SO_SEVERITY, true);
            if ($sev !== false) {
                $where[] = 'severity = :sev';
                $p[':sev'] = $sev;
            }
            $kind = guard_str($_GET['kind'] ?? '', 32);
            if ($kind !== '') {
                $where[] = 'kind = :kind';
                $p[':kind'] = $kind;
            }
            $cols = ['ip', 'path', 'detail', 'user_email', 'user_agent'];
            [$table, $order, $pick] = ['security_event', 'last_at DESC, id DESC', 'id, created_at, last_at, hits, kind, severity, stopped, ip, method, path, detail, sample, user_email, user_agent, state, note, handled_by, handled_at'];
        } else {
            $class = guard_str($_GET['status'] ?? '', 6);
            if (in_array($class, ['2', '3', '4', '5'], true)) {
                $where[] = "status BETWEEN {$class}00 AND {$class}99";
            }
            $m = guard_str($_GET['method'] ?? '', 6);
            if (in_array($m, ['GET', 'POST'], true)) {
                $where[] = 'method = :m';
                $p[':m'] = $m;
            }
            $cols = ['ip', 'path', 'user_email', 'user_agent'];
            [$table, $order, $pick] = ['web_log', 'id DESC', 'id, at, ip, method, path, status, ms, user_email, user_agent'];
        }
        if ($q !== '') {
            $or = [];
            foreach ($cols as $i => $c) {
                $or[] = "$c LIKE :q$i";
                $p[":q$i"] = $like;
            }
            $where[] = '(' . implode(' OR ', $or) . ')';
        }
        $w = $where ? ' WHERE ' . implode(' AND ', $where) : '';
        try {
            $st = $pdo->prepare("SELECT $pick FROM $table$w ORDER BY $order LIMIT " . ($csv ? 10000 : $per) . ($csv ? '' : ' OFFSET ' . ($page - 1) * $per));
            $st->execute($p);
            if ($csv) {
                guard_log($pdo, $user, 'security.export', ['category' => 'security', 'level' => 'notice', 'summary' => 'Downloaded the ' . ($view === 'web' ? 'website log' : 'security events')]);
                so_csv($view === 'web' ? 'spectranox-website-log' : 'spectranox-security-events', explode(', ', $pick), $st->fetchAll(PDO::FETCH_ASSOC));
            }
            $rows = $st->fetchAll(PDO::FETCH_ASSOC);
            $n = $pdo->prepare("SELECT COUNT(*) FROM $table$w");
            $n->execute($p);
        } catch (Throwable $e) {
            guard_fail(500, 'Could not load this list.', $e);
        }
        guard_ok(['rows' => $rows, 'total' => (int) $n->fetchColumn(), 'per_page' => $per, 'page' => $page, 'on' => $view !== 'web' || shield_setting($pdo, 'web_log') === '1']);
    }

    if ($view === 'blocks') {
        $rows = $pdo->query("SELECT id, ip, allow, reason, made_by, created_at, until, lifted_at, lifted_by, hits, last_hit,
                (lifted_at IS NULL AND (until IS NULL OR until > NOW())) AS active
            FROM security_block ORDER BY active DESC, id DESC LIMIT 200")->fetchAll(PDO::FETCH_ASSOC);
        guard_ok(['rows' => $rows, 'mine' => guard_ip_key(guard_client_ip())]);
    }

    if ($view === 'errors') {
        $rows = $pdo->query("SELECT MAX(created_at) AS last_at, COUNT(*) AS hits, COUNT(DISTINCT visitor_key) AS people, label, MAX(detail) AS detail, MAX(path) AS path
            FROM analytics_event WHERE type = 'error' AND created_at > NOW() - INTERVAL 30 DAY GROUP BY label ORDER BY last_at DESC LIMIT 100")->fetchAll(PDO::FETCH_ASSOC);
        guard_ok(['rows' => $rows]);
    }

    if ($view === 'settings' || $view === 'overview') {
        $set = [];
        foreach (array_merge(SO_SWITCHES, array_keys(SO_NUMBERS)) as $k) {
            $set[$k] = in_array($k, SO_SWITCHES, true) ? shield_setting($pdo, $k) === '1' : (int) shield_setting($pdo, $k);
        }
        if ($super) {
            shield_look_at_address($pdo);
        }
        $team = $pdo->query("SELECT COUNT(*) AS n, SUM(two_step_at IS NOT NULL) AS two FROM users WHERE disabled_at IS NULL AND (role IN ('admin', 'super_admin') OR (privileges IS NOT NULL AND privileges NOT IN ('', '[]')))")->fetch(PDO::FETCH_ASSOC);
        $direct = shield_setting($pdo, 'address_seen') === 'direct' || guard_trusted_proxies() !== [];
        $https = guard_is_local_host() || (($_SERVER['HTTPS'] ?? '') !== '' && $_SERVER['HTTPS'] !== 'off') || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https';
        $checks = [
            ['ok' => $set['protect'], 'label' => 'Attacks are stopped', 'fix' => 'Turn on "Stop attacks".'],
            ['ok' => $set['auto_block'] && $direct, 'label' => 'Attackers are blocked automatically',
                'fix' => $set['auto_block'] ? 'Your hosting hides visitors\' real addresses, so nobody is blocked automatically. Add your CDN to trusted_proxies in config.local.php.' : 'Turn on "Block attackers".'],
            ['ok' => (int) $team['n'] === (int) $team['two'], 'label' => 'The whole team uses two-step sign-in', 'fix' => ((int) $team['n'] - (int) $team['two']) . ' team ' . ((int) $team['n'] - (int) $team['two'] === 1 ? 'member signs' : 'members sign') . ' in with a password only.'],
            ['ok' => $https, 'label' => 'The connection is encrypted', 'fix' => 'Turn on HTTPS at your hosting.'],
            ['ok' => !filter_var(ini_get('display_errors'), FILTER_VALIDATE_BOOLEAN) || guard_is_local_host(), 'label' => 'Error details are hidden from visitors', 'fix' => 'Set display_errors to Off in your hosting\'s PHP settings.'],
            ['ok' => $set['web_log'], 'label' => 'The website log is on', 'fix' => 'Turn on "Website log".'],
        ];
        if ($view === 'settings') {
            $mailDown = $pdo->query("SELECT meta_value FROM schema_meta WHERE meta_key = 'mail_down'")->fetchColumn();
            guard_ok(['codes' => ['way' => code_way($pdo), 'whatsapp' => pv_wa_key() !== '', 'test_copy' => pv_test_mode(), 'mail_failed' => $mailDown === '1'],
                'settings' => $set, 'checks' => $checks, 'can_edit' => $super, 'my_two_step' => (bool) $pdo->query('SELECT two_step_at IS NOT NULL FROM users WHERE id = ' . (int) $user['id'])->fetchColumn()]);
        }
        $one = static fn (string $sql) => (int) $pdo->query($sql)->fetchColumn();
        $attack = "kind NOT IN ('account', 'new_place', 'blocked')";
        guard_ok([
            'checks'  => $checks,
            'now'     => [
                'open'     => $one("SELECT COUNT(*) FROM security_event WHERE state = 'open'"),
                'urgent'   => $one("SELECT COUNT(*) FROM security_event WHERE state = 'open' AND severity >= 3"),
                'stopped'  => $one("SELECT COALESCE(SUM(hits), 0) FROM security_event WHERE stopped = 1 AND $attack AND last_at > NOW() - INTERVAL 1 DAY"),
                'blocked'  => $one('SELECT COUNT(*) FROM security_block WHERE allow = 0 AND lifted_at IS NULL AND (until IS NULL OR until > NOW())'),
                'requests' => $one('SELECT COUNT(*) FROM web_log WHERE at > NOW() - INTERVAL 1 DAY'),
                'failed'   => $one("SELECT COUNT(*) FROM activity_log WHERE action IN ('login.failed', 'login.google_failed') AND created_at > NOW() - INTERVAL 1 DAY"),
                'visitors' => $one('SELECT COUNT(DISTINCT visitor_key) FROM analytics_session WHERE last_activity > NOW() - INTERVAL 5 MINUTE'),
            ],
            'days'    => $pdo->query("SELECT DATE(last_at) AS d, SUM(hits) AS n, SUM(IF(stopped = 1, hits, 0)) AS stopped FROM security_event WHERE $attack AND last_at >= CURDATE() - INTERVAL 13 DAY GROUP BY DATE(last_at)")->fetchAll(PDO::FETCH_ASSOC),
            'kinds'   => $pdo->query("SELECT kind, SUM(hits) AS n FROM security_event WHERE $attack AND last_at > NOW() - INTERVAL 30 DAY GROUP BY kind ORDER BY n DESC LIMIT 8")->fetchAll(PDO::FETCH_ASSOC),
            'sources' => $pdo->query("SELECT e.ip, SUM(e.hits) AS n, MAX(e.last_at) AS last_at, MAX(e.severity) AS severity,
                    EXISTS (SELECT 1 FROM security_block b WHERE b.ip = e.ip AND b.allow = 0 AND b.lifted_at IS NULL AND (b.until IS NULL OR b.until > NOW())) AS blocked
                FROM security_event e WHERE $attack AND e.last_at > NOW() - INTERVAL 7 DAY AND e.ip <> '' GROUP BY e.ip ORDER BY severity DESC, n DESC LIMIT 6")->fetchAll(PDO::FETCH_ASSOC),
            'latest'  => $pdo->query("SELECT id, last_at, kind, severity, stopped, ip, detail, state, hits FROM security_event WHERE state = 'open' ORDER BY severity DESC, last_at DESC LIMIT 6")->fetchAll(PDO::FETCH_ASSOC),
        ]);
    }
    guard_fail(400, 'Unknown view.');
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    guard_fail(405, 'Method not allowed.');
}
$body = guard_body();
switch (guard_str($body['action'] ?? '', 12)) {
    case 'state':
        $state = guard_str($body['state'] ?? '', 12);
        $ids = array_slice(array_values(array_filter(array_map('intval', is_array($body['ids'] ?? null) ? $body['ids'] : []))), 0, 200);
        if (!in_array($state, ['open', 'done', 'false_alarm'], true) || $ids === []) {
            guard_fail(400, 'Choose at least one event.');
        }
        $note = guard_str($body['note'] ?? '', 500);
        $in = implode(',', $ids);
        // A false alarm no longer counts towards a block.
        $st = $pdo->prepare("UPDATE security_event SET state = :s, handled_by = :b, handled_at = NOW(), note = IF(:n = '', note, :n2)" . ($state === 'false_alarm' ? ', score = 0' : '') . " WHERE id IN ($in)");
        $st->execute([':s' => $state, ':b' => $state === 'open' ? '' : $me, ':n' => $note, ':n2' => $note]);
        guard_log($pdo, $user, 'security.review', ['category' => 'settings', 'summary' => $st->rowCount() . ' security event(s) marked as ' . str_replace('_', ' ', $state)]);
        guard_ok();

    case 'block':
        $ip = so_ip(guard_str($body['ip'] ?? '', 64));
        $allow = !empty($body['allow']);
        $hours = (int) ($body['hours'] ?? 24);
        if ($ip === null) {
            guard_fail(422, 'Enter a valid IP address, for example 203.0.113.7.');
        }
        if (!in_array($hours, [0, 1, 24, 168, 720], true)) {
            guard_fail(422, 'Choose how long.');
        }
        if ($allow && !$super) {
            guard_fail(403, 'Only a super admin can always allow an address.');
        }
        if (!$allow && $ip === guard_ip_key(guard_client_ip())) {
            guard_fail(422, 'This is your own address. Blocking it would lock you out.');
        }
        if (!$allow && guard_trusted_proxies() === [] && shield_setting($pdo, 'address_seen') === 'proxy') {
            guard_fail(422, 'Your hosting hides visitors\' real addresses. Blocking this one could close the site for everybody.');
        }
        $pdo->prepare('UPDATE security_block SET lifted_at = NOW(), lifted_by = :b WHERE ip = :ip AND lifted_at IS NULL AND (until IS NULL OR until > NOW())')->execute([':b' => $me, ':ip' => $ip]);
        $pdo->prepare('INSERT INTO security_block (ip, allow, reason, made_by, created_at, until) VALUES (:ip, :a, :r, :b, NOW(), ' . ($hours ? "NOW() + INTERVAL $hours HOUR" : 'NULL') . ')')
            ->execute([':ip' => $ip, ':a' => $allow ? 1 : 0, ':r' => guard_str($body['reason'] ?? '', 300), ':b' => $me]);
        guard_log($pdo, $user, $allow ? 'security.allow' : 'security.block', ['category' => 'settings', 'level' => 'notice', 'summary' => ($allow ? 'Always allows ' : 'Blocked ') . $ip]);
        guard_ok();

    case 'lift':
        $st = $pdo->prepare('SELECT ip, allow FROM security_block WHERE id = :i AND lifted_at IS NULL');
        $st->execute([':i' => (int) ($body['id'] ?? 0)]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        if (!$row) {
            guard_fail(404, 'This entry has already ended.');
        }
        if ($row['allow'] && !$super) {
            guard_fail(403, 'Only a super admin can change the allowed addresses.');
        }
        $pdo->prepare('UPDATE security_block SET lifted_at = NOW(), lifted_by = :b WHERE id = :i')->execute([':b' => $me, ':i' => (int) $body['id']]);
        // Otherwise the next small thing would block the address again at once.
        $pdo->prepare('UPDATE security_event SET score = 0 WHERE ip = :ip AND last_at > NOW() - INTERVAL 20 MINUTE')->execute([':ip' => $row['ip']]);
        guard_log($pdo, $user, 'security.lift', ['category' => 'settings', 'level' => 'notice', 'summary' => ($row['allow'] ? 'No longer always allows ' : 'Unblocked ') . $row['ip']]);
        guard_ok();

    case 'settings':
        if (!$super) {
            guard_fail(403, 'Only a super admin can change the protection.');
        }
        $changed = [];
        foreach (is_array($body['settings'] ?? null) ? $body['settings'] : [] as $k => $v) {
            if (in_array($k, SO_SWITCHES, true)) {
                $new = !empty($v) ? '1' : '0';
                if ($k === 'team_two_step' && $new === '1' && !$pdo->query('SELECT two_step_at IS NOT NULL FROM users WHERE id = ' . (int) $user['id'])->fetchColumn()) {
                    guard_fail(422, 'Turn on two-step sign-in for your own account first. Otherwise you would lock yourself out.');
                }
            } elseif (isset(SO_NUMBERS[$k])) {
                [$lo, $hi] = SO_NUMBERS[$k];
                if (!is_numeric($v) || (int) $v < $lo || (int) $v > $hi) {
                    guard_fail(422, "Choose a number from $lo to $hi.");
                }
                $new = (string) (int) $v;
            } elseif ($k === 'code_way') {
                $new = is_string($v) ? $v : '';
                if (!in_array($new, CODE_WAYS, true)) {
                    guard_fail(422, 'Choose how codes are sent.');
                }
                if (in_array($new, ['whatsapp', 'both'], true) && pv_channel() !== 'whatsapp') {
                    guard_fail(422, 'This server has no WhatsApp key yet, so nobody could register. Add whatsapp_api_key to config.local.php first.');
                }
            } else {
                continue;
            }
            if ($new !== shield_setting($pdo, (string) $k)) {
                shield_set($pdo, (string) $k, $new);
                $changed[] = str_replace('_', ' ', (string) $k) . ' ' . (in_array($k, SO_SWITCHES, true) ? ($new === '1' ? 'on' : 'off') : $new);
            }
        }
        if ($changed) {
            guard_log($pdo, $user, 'security.settings', ['category' => 'security', 'level' => 'warning', 'summary' => 'Protection changed: ' . implode(', ', $changed)]);
        }
        guard_ok();

    case 'test_code':
        if (!$super) {
            guard_fail(403, 'Only a super admin can send a test.');
        }
        guard_rate_limit($pdo, 'code-test', 6, 900);
        if (($body['by'] ?? '') === 'email') {
            $ok = code_mail($me, 'Spectranox test e-mail', "This is a test from Security, Protection on your website.\n\nIf you can read it, e-mail codes work.\n\n— Spectranox");
            $pdo->prepare("INSERT INTO schema_meta (meta_key, meta_value) VALUES ('mail_down', :v) ON DUPLICATE KEY UPDATE meta_value = VALUES(meta_value)")->execute([':v' => $ok ? '0' : '1']);
            $ok ? guard_ok(['message' => "Handed over for $me. It works only if it really arrives: check the inbox and spam."])
                : guard_fail(502, 'This server refused to send the e-mail, so e-mail does not work.');
        }
        $st = $pdo->prepare('SELECT name, phone, contact_verified_at FROM users WHERE id = :i');
        $st->execute([':i' => $user['id']]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        $to  = !empty($row['contact_verified_at']) && $row['phone'] ? pv_wa_number((string) pv_normalise((string) $row['phone'])) : null;
        if ($to === null) {
            guard_fail(422, 'Verify your own WhatsApp number first, under Settings.');
        }
        if (pv_wa_key() === '') {
            guard_fail(422, 'This server has no WhatsApp key yet. Add whatsapp_api_key to config.local.php.');
        }
        $r = pv_send_whatsapp($to, (string) $row['name'], code_new());
        guard_log($pdo, $user, 'security.test_code', ['category' => 'settings', 'summary' => 'Test code on WhatsApp ' . ($r['ok'] ? 'sent' : 'not sent (' . $r['error'] . ')')]);
        $r['ok'] ? guard_ok(['message' => 'Sent to your number ending in ' . substr($to, -4) . '. Check WhatsApp.'])
            : guard_fail(502, 'WhatsApp refused the message (' . $r['error'] . ').');
}
guard_fail(400, 'Unknown action.');
