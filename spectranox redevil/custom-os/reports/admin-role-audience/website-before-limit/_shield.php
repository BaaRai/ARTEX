<?php
declare(strict_types=1);

/* ==========================================================================
   The shield (2026-12-24): built-in protection for every API request.

   shield_run() is called by connection.php, so no endpoint can forget it:
     1. an address that is blocked is turned away
     2. known attack tools and attack text are recognised; what can only be an
        attack is stopped, what could be an ordinary sentence (we are a security
        company, people write to us about attacks) is only noted
     3. a flood from one address is slowed down
     4. the request goes into the website log when that is switched on

   Every signal has a score. An address that collects 100 within 15 minutes is
   blocked for an hour, the next time for a day, then for a week. Nobody
   from the team, no local address and no address that many visitors share is
   ever blocked by itself.

   This is a second fence, not the first: the endpoints themselves use prepared
   statements, whitelists and permission checks. Managed in the portal under
   Security (security-ops.php). It never breaks a request: a fault here is
   written to the error log and the request goes on.
   ========================================================================== */

if (realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__) {
    http_response_code(404);
    exit;
}

const SHIELD_DEFAULTS = [
    'protect'       => '1',   // stop attacks (0 = only note them)
    'auto_block'    => '1',
    'web_log'       => '1',
    'web_log_days'  => '30',
    'visit_days'    => '365', // page views and clicks
    'event_days'    => '365',
    'flood'         => '300', // requests a minute from one address
    'alert_mail'    => '0',
    'team_two_step' => '0',
    'code_way'      => 'whatsapp', // how codes are sent, see _codes.php
    'address_seen'  => '',    // direct | proxy, see shield_look_at_address()
    'last_alert'    => '0',
];
const SHIELD_BLOCK_AT = 100;

function shield_setting(PDO $pdo, string $name): string
{
    static $all = null;
    if ($all === null || isset($GLOBALS['sx_shield_reload'])) {
        unset($GLOBALS['sx_shield_reload']);
        $all = SHIELD_DEFAULTS;
        try {
            $all = array_merge($all, $pdo->query('SELECT name, value FROM security_setting')->fetchAll(PDO::FETCH_KEY_PAIR));
        } catch (Throwable $e) {
            error_log('[spectranox] shield settings: ' . $e->getMessage());
        }
    }
    return (string) ($all[$name] ?? '');
}

function shield_set(PDO $pdo, string $name, string $value): void
{
    $pdo->prepare('INSERT INTO security_setting (name, value) VALUES (:n, :v) ON DUPLICATE KEY UPDATE value = VALUES(value)')
        ->execute([':n' => $name, ':v' => $value]);
    $GLOBALS['sx_shield_reload'] = true;
}

/** Path and query as they may be stored: nothing secret, nothing personal. */
function shield_path(): string
{
    $u = (string) ($_SERVER['REQUEST_URI'] ?? '');
    $u = (string) preg_replace('/([?&](?:session_id|token|t|code|ticket|email|phone|key|secret|password)=)[^&]*/i', '$1…', $u);
    return mb_substr(mb_scrub((string) preg_replace('/[\x00-\x1F\x7F]+/', '', $u)), 0, 300);
}

/** One entry among the security events. Repeats within ten minutes add up. */
function shield_event(PDO $pdo, string $kind, int $severity, int $score, string $detail, array $more = []): void
{
    try {
        $ip = guard_ip_key(guard_client_ip());
        $who = $more['user'] ?? ($GLOBALS['sx_actor'] ?? null);
        $path = (string) ($more['path'] ?? shield_path());
        $base = strtok($path, '?') ?: '';
        $stopped = !empty($more['stopped']) ? 1 : 0;
        $email = isset($who['email']) ? mb_substr((string) $who['email'], 0, 190) : null;
        $up = $pdo->prepare("UPDATE security_event SET hits = hits + 1, last_at = NOW(), detail = :d WHERE ip = :ip AND kind = :k AND stopped = :s AND user_email <=> :e
            AND state <> 'done' AND SUBSTRING_INDEX(path, '?', 1) = :p AND last_at > NOW() - INTERVAL 10 MINUTE ORDER BY id DESC LIMIT 1");
        $up->execute([':d' => mb_substr($detail, 0, 500), ':ip' => $ip, ':k' => $kind, ':s' => $stopped, ':e' => $email, ':p' => $base]);
        if ($up->rowCount() === 0) {
            $pdo->prepare("INSERT INTO security_event (created_at, last_at, kind, severity, score, stopped, ip, method, path, detail, sample, user_id, user_email, user_agent, state)
                VALUES (NOW(), NOW(), :k, :sev, :sc, :st, :ip, :m, :p, :d, :sa, :uid, :e, :ua, :state)")->execute([
                ':k' => $kind, ':sev' => $severity, ':sc' => $score, ':st' => $stopped, ':ip' => $ip,
                ':m' => substr((string) ($_SERVER['REQUEST_METHOD'] ?? ''), 0, 8), ':p' => $path, ':d' => mb_substr($detail, 0, 500),
                ':sa' => mb_substr(mb_scrub((string) ($more['sample'] ?? '')), 0, 300), ':uid' => $who['id'] ?? null, ':e' => $email,
                ':ua' => mb_substr(mb_scrub((string) ($_SERVER['HTTP_USER_AGENT'] ?? '')), 0, 300),
                // Everyday things such as one mistyped password need nobody's attention.
                ':state' => $severity >= 2 ? 'open' : 'noted',
            ]);
        }
        if ($severity >= 4) {
            shield_alert($pdo, $detail, $ip);
        }
        if ($score > 0) {
            shield_consider_block($pdo, $ip, $detail);
        }
    } catch (Throwable $e) {
        error_log('[spectranox] shield event: ' . $e->getMessage());
    }
}

function shield_consider_block(PDO $pdo, string $ip, string $why): void
{
    $st = $pdo->prepare('SELECT COALESCE(SUM(score * LEAST(hits, 50)), 0) FROM security_event WHERE ip = :ip AND last_at > NOW() - INTERVAL 15 MINUTE');
    $st->execute([':ip' => $ip]);
    if ((int) $st->fetchColumn() < SHIELD_BLOCK_AT || shield_setting($pdo, 'auto_block') !== '1' || shield_setting($pdo, 'protect') !== '1') {
        return;
    }
    if (shield_block_hold($pdo, $ip) !== null) {
        return;
    }
    $st = $pdo->prepare("SELECT COUNT(*) FROM security_block WHERE ip = :ip AND allow = 0 AND made_by = '' AND created_at > NOW() - INTERVAL 30 DAY");
    $st->execute([':ip' => $ip]);
    $hours = [1, 24, 168][min(2, (int) $st->fetchColumn())];
    // One statement: of a burst of requests only one makes the block.
    $in = $pdo->prepare("INSERT INTO security_block (ip, reason, created_at, until) SELECT :ip, :r, NOW(), NOW() + INTERVAL $hours HOUR FROM DUAL
        WHERE NOT EXISTS (SELECT 1 FROM security_block b WHERE b.ip = :ip2 AND b.lifted_at IS NULL AND (b.until IS NULL OR b.until > NOW()))");
    $in->execute([':ip' => $ip, ':ip2' => $ip, ':r' => mb_substr($why, 0, 300)]);
    if ($in->rowCount() === 1) {
        shield_event($pdo, 'blocked', 4, 0, 'Blocked for ' . ($hours === 1 ? 'an hour' : ($hours === 24 ? 'a day' : 'a week')) . ' after repeated attacks', ['stopped' => true]);
    }
}

/** Why this address must not be blocked automatically, or null when it may be. */
function shield_block_hold(PDO $pdo, string $ip): ?string
{
    $one = explode('/', $ip)[0];
    if (!filter_var($one, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE) || guard_ip_in_list($one, ['127.0.0.0/8', '::1'])) {
        return 'local';
    }
    /* Behind a CDN that hides the visitors every request seems to come from the
       CDN; blocking it would close the site for everybody. */
    if (guard_trusted_proxies() === [] && shield_setting($pdo, 'address_seen') !== 'direct') {
        return 'address';
    }
    $st = $pdo->prepare("SELECT 1 FROM activity_log WHERE ip = :ip AND action LIKE 'login.%' AND action IN ('login.success', 'login.google') AND user_role IN ('admin', 'super_admin')
        AND created_at > NOW() - INTERVAL 30 DAY LIMIT 1");
    $st->execute([':ip' => guard_client_ip()]);
    if ($st->fetchColumn()) {
        return 'team';
    }
    $st = $pdo->prepare('SELECT COUNT(DISTINCT visitor_key) FROM analytics_session WHERE ip = :ip AND started_at > NOW() - INTERVAL 1 DAY');
    $st->execute([':ip' => guard_client_ip()]);
    return (int) $st->fetchColumn() > 25 ? 'shared' : null;
}

/** A super admin's own browser adds no forwarding header, so what arrives with
    their request shows whether the address the server sees is the visitor's. */
function shield_look_at_address(PDO $pdo): string
{
    $fwd = trim(explode(',', (string) ($_SERVER['HTTP_CF_CONNECTING_IP'] ?? $_SERVER['HTTP_X_REAL_IP'] ?? $_SERVER['HTTP_X_FORWARDED_FOR'] ?? ''))[0]);
    $seen = $fwd === '' || guard_ip_key($fwd) === guard_ip_key(guard_client_ip()) ? 'direct' : 'proxy';
    if (shield_setting($pdo, 'address_seen') !== $seen) {
        shield_set($pdo, 'address_seen', $seen);
    }
    return $seen;
}

/** At most one e-mail in 30 minutes, to the super admins. */
function shield_alert(PDO $pdo, string $what, string $ip): void
{
    if (shield_setting($pdo, 'alert_mail') !== '1' || guard_is_local_host()) {
        return;
    }
    $now = time();
    $pdo->exec("INSERT IGNORE INTO security_setting (name, value) VALUES ('last_alert', '0')");
    $st = $pdo->prepare("UPDATE security_setting SET value = :n WHERE name = 'last_alert' AND CAST(value AS UNSIGNED) < :o");
    $st->execute([':n' => (string) $now, ':o' => $now - 1800]);
    if ($st->rowCount() !== 1) {
        return;
    }
    $from = getenv('SPECTRANOX_CONTACT_FROM') ?: 'no-reply@spectranox.in';
    $site = rtrim((string) (guard_config()['site_url'] ?? 'https://spectranox.in'), '/');
    foreach ($pdo->query("SELECT email FROM users WHERE role = 'super_admin' AND disabled_at IS NULL LIMIT 5")->fetchAll(PDO::FETCH_COLUMN) as $to) {
        @mail($to, 'Spectranox security alert', guard_header_text($what, 300) . "\n\nAddress: $ip\nTime: " . date('j M Y, H:i') . "\n\nSee what happened: $site/portal/security\n",
            "From: Spectranox <{$from}>\r\nContent-Type: text/plain; charset=utf-8\r\n");
    }
}

/* What the endpoints already write to the activity log, read as signals. */
const SHIELD_SIGNALS = [ // action => [kind, severity, score]
    'login.failed'                 => ['sign_in', 1, 8],
    'login.google_failed'          => ['sign_in', 1, 8],
    'login.disabled'               => ['sign_in', 2, 10],
    'login.throttled'              => ['guessing', 3, 15],
    'two_step.wrong'               => ['two_step', 3, 12],
    'access_denied'                => ['no_access', 2, 10],
    'user.manage_denied'           => ['no_access', 3, 15],
    'activity_log.purge_denied'    => ['no_access', 3, 15],
    'licence.pay_details_denied'   => ['no_access', 3, 15],
    'file.denied'                  => ['no_access', 2, 12],
    'rate_limited'                 => ['too_many', 2, 15],
    'password_reset.bad_token'     => ['reset', 2, 12],
    'password_reset.flood'         => ['reset', 2, 15],
    'password_reset.unknown_email' => ['reset', 1, 4],
    'password_reset.code_wrong'    => ['code', 1, 8],
    'signup.code_wrong'            => ['code', 1, 8],
    'signup.email_code_wrong'      => ['code', 1, 8],
    'phone.code_wrong'             => ['code', 1, 8],
    'account.email_reclaimed'      => ['account', 2, 0],
    'two_step.reset'               => ['account', 2, 0],
    'two_step.off'                 => ['account', 2, 0],
];

function shield_signal(PDO $pdo, ?array $user, string $action, string $level, string $category, string $summary): void
{
    try {
        if (in_array($action, ['login.success', 'login.google'], true) && isset($user['id']) && guard_privileges($user) !== []) {
            $st = $pdo->prepare("SELECT COUNT(*) AS n, SUM(ip = :ip) AS here FROM activity_log WHERE user_id = :u AND action IN ('login.success', 'login.google')");
            $st->execute([':ip' => guard_client_ip(), ':u' => $user['id']]);
            $n = $st->fetch(PDO::FETCH_ASSOC);
            if ((int) $n['n'] > 1 && (int) $n['here'] === 1) {
                shield_event($pdo, 'new_place', 2, 0, 'A team member signed in from an address not seen before', ['user' => $user]);
            }
            return;
        }
        $s = SHIELD_SIGNALS[$action] ?? ($category === 'security' && in_array($level, ['warning', 'critical'], true) ? ['account', 2, 0] : null);
        if ($s !== null) {
            $team = $user !== null && isset($user['role']) && guard_privileges($user) !== [];
            shield_event($pdo, $s[0], $s[1], $team ? 0 : $s[2], $summary, ['user' => $user, 'stopped' => $category === 'security' && $s[2] > 0]);
        }
    } catch (Throwable $e) {
        error_log('[spectranox] shield signal: ' . $e->getMessage());
    }
}

const SHIELD_TOOLS = '~sqlmap|nikto|nuclei|acunetix|netsparker|invicti|nessus|openvas|wpscan|dirbuster|gobuster|feroxbuster|dirsearch|\bffuf\b|wfuzz|masscan|\bnmap\b|zgrab|\bhydra\b|havij|w3af|arachni|skipfish|commix|xsstrike|jaeles|qualys|whatweb|fimap|joomscan|cmsmap|\bzap\b|burpsuite~i';

const SHIELD_PATTERNS = [ // kind => patterns, on lower-case, decoded text
    'sql' => [
        '~\bunion\b\W{1,20}(all\W{1,10})?select\b~',
        '~[\'"`]\s*\)*\s*(or|and|\|\||&&)\s*\(*\s*[\'"]?[\w]+[\'"]?\s*(=|<|>|\blike\b|\bbetween\b)~',
        '~\b(or|and)\s+\(*\d+\s*=\s*\(*\d+~',
        '~\b(sleep|benchmark|pg_sleep|extractvalue|updatexml|load_file|dbms_pipe\.receive_message)\s*\(~',
        '~\binformation_schema\b|\bsqlite_master\b|\bxp_cmdshell\b|\binto\s+(out|dump)file\b|\bwaitfor\s+delay\b~',
        '~;\s*(drop|truncate|alter|insert|update|delete|create)\s+(table|database|into|from|user)\b~',
        '~[\'"]\s*(--|#|/\*)~',
    ],
    'script' => [
        '~<\s*/?\s*script\b~', '~<\s*[a-z][^>]{0,300}\son[a-z]{3,20}\s*=~', '~(javascript|vbscript)\s*:~', '~<\s*(iframe|object|embed|base|meta)\b~', '~\bdocument\s*\.\s*(cookie|write|domain)\b~', '~\bsrcdoc\s*=~',
    ],
    'files' => [
        '~(\.\.[\\\\/]){2,}~', '~/etc/(passwd|shadow|hosts|group)\b~', '~\b(win|boot)\.ini\b~', '~/proc/self/~', '~\x00~', '~(^|[\\\\/])\.(env|git|ssh|aws|htpasswd)\b~',
    ],
    'command' => [
        '~(;|\||&&|`|\$\()\s*(cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|zsh|python\d?|perl|php|powershell|cmd(\.exe)?|certutil|ping|nslookup|rm)\b(\s|$|`|\)|;|\|)~', '~/bin/(ba|z|da)?sh\b~',
    ],
    'code' => [
        '~<\?(php|=)~', '~\b(php|phar|expect|zip|glob)://~', '~\bdata:\s*text/(html|plain)[;,]~', '~\bo:\d+:"[a-z_\\\\]+":\d+:\{~', '~\$\{\s*(jndi|env|sys|lower|upper)\s*:~', '~(\{\{|\$\{|<%=)\s*[\d\'"].{0,30}[*+].{0,30}(\}\}|\}|%>)~',
        '~\b(eval|assert|system|passthru|shell_exec|popen|proc_open)\s*\(\s*(\$_|base64|[\'"])~',
    ],
    'inside' => [
        '~\b(gopher|dict|file|ldap|tftp)://~', '~169\.254\.169\.254|metadata\.google\.internal~', '~https?://(127\.|localhost|0\.0\.0\.0|\[::|10\.\d|192\.168\.)~',
    ],
];
const SHIELD_WORDS = ['sql' => 'Database attack (SQL injection)', 'script' => 'Script injection (XSS)', 'files' => 'Attempt to read server files', 'command' => 'Attempt to run server commands',
    'code' => 'Attempt to run code', 'inside' => 'Attempt to reach the internal network'];

/** Fields where people write sentences: noted, never refused. */
const SHIELD_PROSE = '~^(message|description|notes?|details?|body|content|reason|comment|summary|title|label|bio|about|address|company|name|fullname|project_name|text|answer|question|requirement.*|brief|scope|feedback|review|quote|cover.*|admin_.*|pay_note|team_note|greeting|html|value|items|manifest|data|path|referrer|.*_text|.*_message)$~i';
const SHIELD_NEVER = '~^(password|confirmpassword|pass|id_token|idtoken|firebase_id_token|session_id|token|ticket|code|otp|email_code|phone_proof|secret|qr|key)$~i';

function shield_clean(string $v): string
{
    $v = substr($v, 0, 20000);
    for ($i = 0; $i < 3 && preg_match('/%[0-9a-f]{2}/i', $v); $i++) {
        $v = rawurldecode($v);
    }
    $v = html_entity_decode($v, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    $v = (string) preg_replace('~/\*.*?\*/~s', ' ', $v);
    return strtolower($v);
}

/** [kind, field, sample, may be a sentence] of the first attack found, or null. */
function shield_inspect(): ?array
{
    $soft = null;
    $budget = 400;
    $look = static function ($v, string $field, bool $prose) use (&$look, &$soft, &$budget): ?array {
        if (--$budget < 0) {
            return null;
        }
        if (is_array($v)) {
            foreach ($v as $k => $x) {
                $k = (string) $k;
                if ($hit = $look($x, is_numeric($k) ? $field : $k, $prose || (!is_numeric($k) && (bool) preg_match(SHIELD_PROSE, $k)))) {
                    return $hit;
                }
                if (!is_numeric($k) && ($hit = $look($k, 'field name', false))) {
                    return $hit;
                }
            }
            return null;
        }
        if (!is_string($v) || strlen($v) < 4 || preg_match(SHIELD_NEVER, $field)) {
            return null;
        }
        $t = shield_clean($v);
        foreach (SHIELD_PATTERNS as $kind => $list) {
            foreach ($list as $p) {
                if (($kind !== 'inside' || $field !== 'referring page') && preg_match($p, $t, $m, PREG_OFFSET_CAPTURE)) {
                    $hit = [$kind, $field, substr($t, max(0, $m[0][1] - 40), 200), $prose];
                    if (!$prose) {
                        return $hit;
                    }
                    $soft ??= $hit;
                    return null;
                }
            }
        }
        return null;
    };
    $prose = basename((string) ($_SERVER['SCRIPT_NAME'] ?? '')) === 'track.php'; // addresses people arrive with
    $hit = $look($_GET, 'address', false)
        ?? $look(['path' => (string) ($_SERVER['PATH_INFO'] ?? '')], 'address', false)
        ?? $look($_POST ?: (stripos((string) ($_SERVER['CONTENT_TYPE'] ?? ''), 'json') !== false ? guard_body() : []), 'form', $prose);
    if ($hit === null) {
        // Our own pages as the referring page say nothing; elsewhere it is somebody else's address.
        $own = '~^https?://' . preg_quote((string) ($_SERVER['HTTP_HOST'] ?? ''), '~') . '(/|$)~i';
        foreach (['HTTP_USER_AGENT' => 'browser name', 'HTTP_REFERER' => 'referring page', 'HTTP_X_SESSION_ID' => 'session', 'HTTP_X_FORWARDED_FOR' => 'forwarding header'] as $h => $label) {
            if ($hit = $look((string) preg_replace($h === 'HTTP_REFERER' ? $own : '~^$~', '/', (string) ($_SERVER[$h] ?? '')), $label, $h === 'HTTP_REFERER')) {
                break;
            }
        }
    }
    return $hit ?? $soft;
}

function shield_refuse(int $code, string $message): void
{
    if (!headers_sent()) {
        header('Content-Type: application/json; charset=utf-8');
        header('X-Content-Type-Options: nosniff');
        header('Cache-Control: no-store');
    }
    http_response_code($code);
    echo json_encode(['success' => false, 'code' => 'shield', 'message' => $message]);
    exit;
}

function shield_run(PDO $pdo): void
{
    static $done = false;
    if ($done || PHP_SAPI === 'cli') {
        return;
    }
    $done = true;
    try {
        $ip = guard_ip_key(guard_client_ip());
        $script = basename((string) ($_SERVER['SCRIPT_NAME'] ?? ''));
        $protect = shield_setting($pdo, 'protect') === '1';

        $st = $pdo->prepare('SELECT id, allow, until, TIMESTAMPDIFF(SECOND, NOW(), until) AS rest FROM security_block WHERE ip = :ip AND lifted_at IS NULL AND (until IS NULL OR until > NOW()) ORDER BY allow DESC, id DESC LIMIT 1');
        $st->execute([':ip' => $ip]);
        $b = $st->fetch(PDO::FETCH_ASSOC);
        $trusted = $b && $b['allow'];
        if ($b && !$trusted) {
            $pdo->prepare('UPDATE security_block SET hits = hits + 1, last_hit = NOW() WHERE id = :i')->execute([':i' => $b['id']]);
            if ($b['until'] !== null) {
                header('Retry-After: ' . max(60, (int) $b['rest']));
            }
            shield_refuse(403, 'Access from your network is paused for security reasons. If you think this is a mistake, write to contact@spectranox.in.');
        }

        $logOn = shield_setting($pdo, 'web_log') === '1';
        $start = (float) ($_SERVER['REQUEST_TIME_FLOAT'] ?? microtime(true));
        // Page views have their own table; this screen's own refreshing would only be noise.
        $quiet = in_array($script, ['track.php', 'security-ops.php', 'activity-log.php'], true) && ($_SERVER['REQUEST_METHOD'] ?? '') !== 'DELETE';
        if ($logOn && !$quiet) {
            register_shutdown_function(static function () use ($pdo, $start): void {
                shield_log_request($pdo, $start);
            });
        }

        if (!$trusted) {
            $limit = max(60, (int) shield_setting($pdo, 'flood'));
            $bucket = 'flood|' . $ip . '|' . intdiv(time(), 60);
            $pdo->prepare('INSERT INTO rate_limit (bucket) VALUES (:b)')->execute([':b' => $bucket]);
            $st = $pdo->prepare('SELECT COUNT(*) FROM rate_limit WHERE bucket = :b');
            $st->execute([':b' => $bucket]);
            $n = (int) $st->fetchColumn();
            // Where the hosting hides the visitors' addresses this would count everybody together.
            $known = guard_trusted_proxies() !== [] || shield_setting($pdo, 'address_seen') === 'direct';
            if ($n > $limit && $protect && $known) {
                if ($n % 50 === 1) {
                    shield_event($pdo, 'flood', 3, 20, "More than $limit requests in a minute", ['stopped' => true]);
                }
                header('Retry-After: 60');
                shield_refuse(429, 'Too many requests. Please wait a minute and try again.');
            }

            $ua = (string) ($_SERVER['HTTP_USER_AGENT'] ?? '');
            if ($ua !== '' && preg_match(SHIELD_TOOLS, $ua, $m)) {
                shield_event($pdo, 'tool', 3, 35, 'Attack tool: ' . strtolower($m[0]), ['stopped' => $protect, 'sample' => $ua]);
                if ($protect) {
                    shield_refuse(403, 'This request was stopped for security reasons.');
                }
            }
            if (!in_array((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'), ['GET', 'POST', 'HEAD', 'OPTIONS'], true)) {
                shield_event($pdo, 'probe', 2, 15, 'Unusual request method', ['stopped' => true]);
                shield_refuse(405, 'Method not allowed.');
            }
            if ($hit = shield_inspect()) {
                // A signed-in team member searches the logs for such words, and edits pages.
                $user = guard_session_token() !== '' ? guard_user($pdo, true) : null;
                if ($user === null || guard_privileges($user) === []) {
                    [$kind, $field, $sample, $prose] = $hit;
                    $stop = $protect && !$prose;
                    shield_event($pdo, $kind, $prose ? 2 : 3, $prose ? 0 : 35, SHIELD_WORDS[$kind] . ' in "' . mb_substr(mb_scrub($field), 0, 60) . '"', ['stopped' => $stop, 'sample' => $sample]);
                    if ($stop) {
                        shield_refuse(403, 'This request was stopped for security reasons. If you think this is a mistake, write to contact@spectranox.in.');
                    }
                }
            }
        }
        if (random_int(1, 400) === 1) {
            shield_tidy($pdo);
        }
    } catch (Throwable $e) {
        error_log('[spectranox] shield: ' . $e->getMessage());
    }
}

function shield_log_request(PDO $pdo, float $start): void
{
    try {
        if ($pdo->inTransaction()) {
            $pdo->rollBack(); // the script ended half-way; nothing of it was meant to stay
        }
        $who = $GLOBALS['sx_actor'] ?? null;
        $pdo->prepare('INSERT INTO web_log (at, ip, method, path, status, ms, user_id, user_email, user_agent) VALUES (NOW(), :ip, :m, :p, :s, :ms, :u, :e, :ua)')->execute([
            ':ip' => guard_ip_key(guard_client_ip()), ':m' => substr((string) ($_SERVER['REQUEST_METHOD'] ?? ''), 0, 8), ':p' => shield_path(), ':s' => (int) http_response_code(),
            ':ms' => (int) min(999999, round((microtime(true) - $start) * 1000)), ':u' => $who['id'] ?? null, ':e' => $who['email'] ?? null,
            ':ua' => mb_substr(mb_scrub((string) ($_SERVER['HTTP_USER_AGENT'] ?? '')), 0, 300),
        ]);
    } catch (Throwable $e) {
        error_log('[spectranox] web log: ' . $e->getMessage());
    }
}

/** Old entries go, a few thousand at a time. */
function shield_tidy(PDO $pdo): void
{
    $days = static fn (string $k, int $least) => max($least, (int) shield_setting($pdo, $k));
    foreach ([
        ['web_log', 'at', $days('web_log_days', 1)],
        ['security_event', 'last_at', $days('event_days', 30)],
        ['verify_check', 'at', $days('event_days', 30)],
        ['analytics_event', 'created_at', $days('visit_days', 30)],
        ['analytics_session', 'started_at', $days('visit_days', 30)],
    ] as [$table, $col, $d]) {
        $pdo->exec("DELETE FROM `$table` WHERE `$col` < NOW() - INTERVAL $d DAY LIMIT 5000");
    }
}
