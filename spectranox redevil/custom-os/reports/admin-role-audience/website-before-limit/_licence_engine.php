<?php
declare(strict_types=1);

/* ==========================================================================
   The licence server, inside the website (2026-12-23)

   Owner: everything runs on spectranox.in, on shared hosting, in PHP. A
   Security OS licence is one record in the Firebase licence database, under
   the hash of its key; the OS reads that record when somebody types the key.
   This file makes and changes those records with the project's service
   account. The formats must stay the same as spectranox-admin.py of the OS
   project (new_key, key_hash, cloud_auth, published_record).

   A super admin connects it once: Licence orders > Licence server > upload
   the service-account file. It is checked, encrypted and kept in the
   database; the key that opens it is in licence-vault.local.php, which this
   file makes and which is in no repository and no upload package.

   Licence keys are kept encrypted the same way, so their owner can see them
   again. Never log, e-mail or put in a URL: a key, the account file, a token.
   ========================================================================== */

if (realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__) {
    http_response_code(404);
    exit;
}
require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_os_audience.php'; // the role of a licence, and who gets which offer

const LE_DB       = 'https://spectranox-os-default-rtdb.firebaseio.com';
const LE_VAULT    = __DIR__ . '/licence-vault.local.php';
const LE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const LE_FRESH    = 60; // minutes after signing in that a key can be shown
/* Ids, names and order as in control.json of the OS project. The limits are the
   owner's (2026-12-23) and only the start: the team changes them under Licence
   orders > Editions, kept in licence_edition.plan. Every limit is written into
   the licence itself (le_limits), where the OS reads and applies it.
     model_b      largest on-device model, in billions of parameters
     tokens_m     online AI, in million tokens a month (UTC, unused ones lapse); 0 = on-device only
     scan         listed = only "targets"; own = only websites the person adds, "sites" a month; any
     months       how long a paid licence lasts; 0 = no end date */
const LE_EDITIONS = [
    'student'    => ['label' => 'Free Edition', 'rank' => 1, 'max_devices' => 1, 'model_b' => 8, 'tokens_m' => 0, 'scan' => 'listed', 'sites' => 0, 'months' => 0,
        'targets' => ['scanme.nmap.org', 'testphp.vulnweb.com', 'testasp.vulnweb.com', 'testaspnet.vulnweb.com', 'testhtml5.vulnweb.com'], 'price' => null],
    'security'   => ['label' => 'Security Edition', 'rank' => 2, 'max_devices' => 2, 'model_b' => 32, 'tokens_m' => 1, 'scan' => 'own', 'sites' => 10, 'months' => 12, 'targets' => [], 'price' => 749900],
    'enterprise' => ['label' => 'Ultimate Security Edition', 'rank' => 3, 'max_devices' => 5, 'model_b' => 92, 'tokens_m' => 10, 'scan' => 'any', 'sites' => 0, 'months' => 12, 'targets' => [], 'price' => 1649900],
];
/* The model sizes the OS knows (control.json, tiers). */
const LE_TIERS = ['1.5b' => 1.5, '2b' => 2, '4b' => 4, '8b' => 8, '16b' => 16, '24b' => 24, '32b' => 32, '48b' => 48, '72b' => 72, '92b' => 92];
/* The gateway takes one credit for 1,000 tokens (normalize_pricing, default price). */
const LE_CREDITS_PER_MILLION = 1000;

final class LeError extends RuntimeException
{
    public function __construct(string $message, public int $status = 503, public string $slug = 'unavailable')
    {
        parent::__construct($message);
    }
}

/* --------------------------------------------------------------- secrets */

function le_vault(bool $make = false): ?string
{
    static $key = null;
    if ($key !== null) {
        return $key;
    }
    if (!is_file(LE_VAULT) && $make) {
        $text = "<?php\n/* Opens the licence data in the database. Keep a private copy; never share it.\n   Without it, saved licence keys cannot be shown again. */\n"
            . "if (realpath((string) (\$_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__) { http_response_code(404); exit; }\nreturn '" . bin2hex(random_bytes(32)) . "';\n";
        $h = @fopen(LE_VAULT, 'x'); // never over an existing one
        if ($h !== false) {
            fwrite($h, $text);
            fclose($h);
            @chmod(LE_VAULT, 0600);
        }
    }
    $v = is_file(LE_VAULT) ? require LE_VAULT : null;
    if (!is_string($v) || !preg_match('/^[a-f0-9]{64}$/', $v)) {
        return null;
    }
    return $key = (string) hex2bin($v);
}

function le_seal(string $text, string $for): string
{
    $vault = le_vault();
    if ($vault === null) {
        throw new LeError('The licence vault is missing.');
    }
    $iv  = random_bytes(12);
    $tag = '';
    $box = openssl_encrypt($text, 'aes-256-gcm', hash_hmac('sha256', $for, $vault, true), OPENSSL_RAW_DATA, $iv, $tag);
    if ($box === false) {
        throw new LeError('Encryption is not available.');
    }
    return base64_encode($iv . $tag . $box);
}

function le_open(?string $sealed, string $for): ?string
{
    $vault = le_vault();
    $raw   = base64_decode((string) $sealed, true);
    if ($vault === null || $raw === false || strlen($raw) < 28) {
        return null;
    }
    $text = openssl_decrypt(substr($raw, 28), 'aes-256-gcm', hash_hmac('sha256', $for, $vault, true), OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16));
    return $text === false ? null : $text;
}

/* -------------------------------------------------------------- settings */

function le_settings(PDO $pdo): array
{
    $r = $pdo->query('SELECT * FROM licence_engine WHERE id = 1')->fetch(PDO::FETCH_ASSOC) ?: [];
    return $r + ['service_box' => null, 'service_email' => '', 'token_box' => null, 'token_until' => 0, 'free_on' => 1, 'free_daily' => 200, 'connected_at' => null];
}

function le_ready(PDO $pdo): bool
{
    return !empty(le_settings($pdo)['service_box']) && le_vault() !== null;
}

/** A stand-in address is accepted only on a developer's own machine. */
function le_local(string $url): bool
{
    return guard_is_local_host() && (bool) preg_match('#^http://127\.0\.0\.1:\d+(/|$)#', $url);
}

function le_db_url(): string
{
    $v = getenv('SPECTRANOX_LICENCE_DB');
    return is_string($v) && le_local($v) ? rtrim($v, '/') : LE_DB;
}

/* -------------------------------------------------------------- Firebase */

/** [status, decoded answer]; status 0 = no answer. */
function le_http(string $method, string $url, ?string $body, array $headers): array
{
    static $ch = null;
    $ch ??= curl_init();
    curl_reset($ch);
    curl_setopt_array($ch, [
        CURLOPT_URL => $url, CURLOPT_CUSTOMREQUEST => $method, CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_TIMEOUT => 12, CURLOPT_CONNECTTIMEOUT => 6, CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_HTTPHEADER => $headers,
    ]);
    if ($body !== null) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
    }
    $text = curl_exec($ch);
    return [is_string($text) ? (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE) : 0, is_string($text) ? json_decode($text, true) : null];
}

/** Claims signed with the service account's key (RS256). */
function le_jwt(array $sa, array $claims): string
{
    $b64  = static fn (string $s): string => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
    $head = ['alg' => 'RS256', 'typ' => 'JWT'] + (empty($sa['private_key_id']) ? [] : ['kid' => (string) $sa['private_key_id']]);
    $input = $b64((string) json_encode($head, JSON_UNESCAPED_SLASHES)) . '.' . $b64((string) json_encode($claims, JSON_UNESCAPED_SLASHES));
    $sig = '';
    $pem = openssl_pkey_get_private((string) $sa['private_key']);
    if ($pem === false || !openssl_sign($input, $sig, $pem, OPENSSL_ALGO_SHA256)) {
        throw new LeError('The key in this file cannot be used. Download a new one.', 422, 'bad_file');
    }
    return $input . '.' . $b64($sig);
}

/** A one-hour access token for the service account: [token, seconds]. */
function le_new_token(array $sa): array
{
    $uri = (string) ($sa['token_uri'] ?? '');
    if ($uri !== 'https://oauth2.googleapis.com/token' && !le_local($uri)) {
        throw new LeError('This file does not come from Google.', 422, 'bad_file');
    }
    $now  = time();
    $scope = 'https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email';
    $jwt = le_jwt($sa, ['iss' => $sa['client_email'], 'scope' => $scope, 'aud' => $uri, 'iat' => $now, 'exp' => $now + 3600]);
    [$status, $r] = le_http('POST', $uri, http_build_query(['grant_type' => 'urn:ietf:params:oauth:grant-type:jwt-bearer', 'assertion' => $jwt]),
        ['Content-Type: application/x-www-form-urlencoded']);
    if ($status !== 200 || empty($r['access_token'])) {
        throw new LeError($status === 0 ? 'Google did not answer. Try again in a minute.' : 'Google refused this file. It may have been deleted there; download a new one.', $status === 0 ? 503 : 422, 'refused');
    }
    return [(string) $r['access_token'], (int) ($r['expires_in'] ?? 3600)];
}

function le_token(PDO $pdo): string
{
    static $token = null;
    if ($token !== null) {
        return $token;
    }
    $s = le_settings($pdo);
    if ((int) $s['token_until'] > time() + 300 && ($t = le_open($s['token_box'], 'token')) !== null) {
        return $token = $t;
    }
    $sa = json_decode((string) le_open($s['service_box'], 'service'), true);
    if (!is_array($sa)) {
        throw new LeError('The licence server is not connected.');
    }
    [$t, $life] = le_new_token($sa);
    $pdo->prepare('UPDATE licence_engine SET token_box = :t, token_until = :u WHERE id = 1')->execute([':t' => le_seal($t, 'token'), ':u' => time() + $life]);
    return $token = $t;
}

/** One request to the licence database. Null means "nothing there". */
function le_db(string $method, string $path, ?array $value, string $token, string $query = '')
{
    if (!preg_match('#^[A-Za-z0-9_/-]+$#', $path)) {
        throw new LeError('Bad path.', 500);
    }
    [$status, $data] = le_http($method, le_db_url() . '/spectranox/' . $path . '.json' . $query,
        $value === null ? null : (string) json_encode($value, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
        array_merge(['Content-Type: application/json'], $token === '' ? [] : ['Authorization: Bearer ' . $token]));
    if ($status !== 200) {
        error_log("[spectranox] licence database: $method " . strtok($path, '/') . " answered $status");
        throw new LeError($status === 401 || $status === 403 ? 'The licence database refused the website.' : 'The licence database did not answer.', 503, $status === 401 || $status === 403 ? 'denied' : 'unavailable');
    }
    return $data;
}

/** Check a service-account file and keep it. Returns what the team should know. */
function le_connect(PDO $pdo, string $json): array
{
    $sa = json_decode($json, true);
    if (!is_array($sa) || ($sa['type'] ?? '') !== 'service_account' || empty($sa['client_email']) || empty($sa['private_key'])) {
        throw new LeError('This is not the service-account file. In Firebase: Project settings, Service accounts, Generate new private key.', 422, 'bad_file');
    }
    if (le_vault(true) === null) {
        throw new LeError('The website could not save its vault file. Check that the api folder can be written to.', 500, 'vault');
    }
    [$token, $life] = le_new_token($sa);
    try {
        le_db('GET', 'licenses', null, $token, '?shallow=true');
    } catch (LeError $e) {
        throw $e->slug === 'denied' ? new LeError('This file belongs to another Firebase project. Use the one for spectranox-os.', 422, 'wrong_project') : $e;
    }
    $pdo->prepare('INSERT INTO licence_engine (id, service_box, service_email, token_box, token_until, connected_at) VALUES (1, :s, :e, :t, :u, NOW())
            ON DUPLICATE KEY UPDATE service_box = VALUES(service_box), service_email = VALUES(service_email), token_box = VALUES(token_box), token_until = VALUES(token_until), connected_at = NOW()')
        ->execute([':s' => le_seal($json, 'service'), ':e' => guard_str($sa['client_email'], 190), ':t' => le_seal($token, 'token'), ':u' => time() + $life]);
    return le_status($pdo);
}

/** For the team's page. devices_can_ask: the OS can look a key up, which it does without signing in. */
function le_status(PDO $pdo): array
{
    $s  = le_settings($pdo);
    $on = le_ready($pdo);
    $ask = null;
    if ($on) {
        try {
            le_db('GET', 'licenses/' . bin2hex(random_bytes(16)), null, '');
            $ask = true;
        } catch (LeError $e) {
            $ask = $e->slug === 'denied' ? false : null;
        }
    }
    return ['connected' => $on, 'vault_missing' => !empty($s['service_box']) && le_vault() === null, 'account' => $on ? $s['service_email'] : '',
        'devices_can_ask' => $ask, 'free_on' => (bool) $s['free_on'], 'free_daily' => (int) $s['free_daily'],
        'issued' => (int) $pdo->query('SELECT COUNT(*) FROM licence')->fetchColumn()];
}

/* --------------------------------------------------------------- licences */

function le_new_key(): string
{
    $k = '';
    for ($i = 0; $i < 25; $i++) {
        $k .= ($i && $i % 5 === 0 ? '-' : '') . LE_ALPHABET[random_int(0, 31)];
    }
    return $k;
}

function le_hash(string $key): string
{
    return substr(hash('sha256', 'spectranox-license:' . $key), 0, 32);
}

function le_now(): string
{
    return gmdate('Y-m-d\TH:i:s\Z');
}

/** Make one licence. Call inside a transaction: nothing is kept unless the licence database took it. */
function le_issue(PDO $pdo, int $userId, string $edition, ?string $expires, string $source, ?int $orderId = null): array
{
    $e = le_plans($pdo)[$edition] ?? null;
    if ($e === null) {
        throw new LeError('This edition does not exist.', 422, 'bad_edition');
    }
    $credits = (int) round($e['tokens_m'] * LE_CREDITS_PER_MILLION);
    $token = le_token($pdo);
    $key   = le_new_key();
    $hash  = le_hash($key);
    $now   = le_now();
    // Holds the account until the licence is there: a role that changes now finds this licence too.
    $role  = oa_account_role($pdo, $userId, true);
    $pdo->prepare("INSERT INTO licence (hash, user_id, edition_id, key_box, key_hint, created, source, order_id, role_applied, rec_state, rec_expires, rec_edition, rec_checked_at)
            VALUES (:h, :u, :e, :k, :t, :c, :s, :o, :r, 'active', :x, :e2, NOW())")
        ->execute([':h' => $hash, ':u' => $userId, ':e' => $edition, ':k' => le_seal($key, 'key:' . $hash), ':t' => substr($key, -5), ':c' => $now, ':s' => $source, ':o' => $orderId,
            ':r' => $role, ':x' => $expires, ':e2' => $edition]);
    le_db('PUT', 'licenses/' . $hash, [
        'issued' => true, 'created' => $now] + ($expires === null ? [] : ['expires' => $expires]) + ($role === '' ? [] : ['role' => $role]) + [
        'edition' => $edition, 'max_devices' => $e['max_devices'],
        'credits' => ['balance' => $credits, 'granted' => $credits, 'used' => 0, 'updated' => $now] + ($credits > 0 ? ['monthly' => $credits, 'month' => gmdate('Y-m')] : []),
        'cloud'   => ['auth' => hash('sha256', hash_hmac('sha256', 'spectranox-cloud-v1', $key))],
    ] + array_filter(le_limits($pdo, $e, $hash)), $token);
    return ['hash' => $hash, 'key' => $key];
}

/** Credits an edition gives each calendar month (UTC); null when it has no
    online AI. The OS gateway refills the balance at the first use in a new
    month. A licence without "monthly" keeps its single old balance. */
function le_monthly(array $plan): ?int
{
    $n = (int) round($plan['tokens_m'] * LE_CREDITS_PER_MILLION);
    return $n > 0 ? $n : null;
}

/** What is left now: a balance of an earlier month counts as refilled. */
function le_credits_left(array $c): int
{
    $monthly = (int) ($c['monthly'] ?? 0);
    return $monthly > 0 && ($c['month'] ?? '') !== gmdate('Y-m') ? $monthly : (int) ($c['balance'] ?? 0);
}

/** Every edition with the limits in force: the defaults, changed by what the team saved. */
function le_plans(PDO $pdo): array
{
    $saved = $pdo->query('SELECT edition_id, plan FROM licence_edition')->fetchAll(PDO::FETCH_KEY_PAIR);
    $out = [];
    foreach (LE_EDITIONS as $id => $e) {
        $own = json_decode((string) ($saved[$id] ?? ''), true);
        $out[$id] = array_merge($e, array_intersect_key(is_array($own) ? $own : [], array_flip(['max_devices', 'model_b', 'tokens_m', 'scan', 'sites', 'months', 'targets'])));
        $out[$id]['max_tier'] = le_tier((float) $out[$id]['model_b']);
    }
    return $out;
}

/** The OS size that covers a model limit, so nobody gets less than the edition promises. */
function le_tier(float $b): string
{
    foreach (LE_TIERS as $id => $size) {
        if ($size >= $b) {
            return $id;
        }
    }
    return (string) array_key_last(LE_TIERS);
}

/** "https://www.Example.com/x" -> "example.com"; null when it is not a website address. */
function le_host(string $raw): ?string
{
    $t = strtolower(trim($raw));
    $t = (string) preg_replace('#^[a-z][a-z0-9+.-]*://#', '', $t);
    $t = rtrim((string) preg_replace('#[/?\#].*$#', '', $t), '.');
    $t = (string) preg_replace('#:\d{1,5}$#', '', $t);
    if (preg_match('/[^\x00-\x7f]/', $t) && function_exists('idn_to_ascii')) {
        $t = (string) idn_to_ascii($t, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
    }
    $t = (string) preg_replace('/^www\.(?=[^.]+\.)/', '', $t);
    return strlen($t) <= 190 && preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/', $t) ? $t : null;
}

/** One permitted target of an edition: a host, *.host, an address or a network. */
function le_target(string $raw): ?string
{
    $t = trim($raw);
    if (preg_match('#^(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?$#', $t, $m)) {
        return filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && (!isset($m[2]) || ((int) $m[2] >= 8 && (int) $m[2] <= 32)) ? $t : null;
    }
    $wild = strncmp($t, '*.', 2) === 0;
    $h = le_host($wild ? substr($t, 2) : $t);
    return $h === null ? null : ($wild ? '*.' : '') . $h;
}

/** What the licence says about scanning; null = no limit. Only the named host and its
    www address, never "with subdomains": co.in as a website would open half the country. */
function le_policy(PDO $pdo, array $plan, string $hash): ?array
{
    if ($plan['scan'] === 'any') {
        return null;
    }
    $allow = [];
    foreach ($plan['scan'] === 'listed' ? $plan['targets'] : le_sites($pdo, $hash)['sites'] as $t) {
        if (preg_match('/^(?:\*|\d+\.\d+\.\d+\.\d+)/', $t)) {
            $allow[] = $t;
        } else {
            array_push($allow, '=' . $t, '=www.' . $t);
        }
    }
    return ['mode' => 'allowlist', 'allow' => $allow, 'enforcement' => 'tools', 'note' => $plan['scan'] === 'listed'
        ? 'The ' . $plan['label'] . ' tests only the practice targets. See them in your account on spectranox.in, under Security OS.'
        : 'Add this website to your licence first: spectranox.in, your account, Security OS, My websites.'];
}

/** The limits as the OS reads them from a licence record. null = nothing said, the OS default. */
function le_limits(PDO $pdo, array $plan, string $hash): array
{
    $online = $plan['tokens_m'] > 0;
    return ['max_tier' => $plan['max_tier'], 'features' => $online ? null : ['ai' => ['cloud' => false, 'byo' => false]], 'policy' => le_policy($pdo, $plan, $hash)];
}

/** Websites of one licence. A place is used by every website that was on the list at any
    time this month, so removing one frees its place next month. */
function le_sites(PDO $pdo, string $hash): array
{
    $st = $pdo->prepare('SELECT host FROM licence_site WHERE hash = :h AND removed_at IS NULL ORDER BY id');
    $st->execute([':h' => $hash]);
    $now = $st->fetchAll(PDO::FETCH_COLUMN);
    $st = $pdo->prepare("SELECT DISTINCT host FROM licence_site WHERE hash = :h AND (removed_at IS NULL OR removed_at >= DATE_FORMAT(NOW(), '%Y-%m-01'))");
    $st->execute([':h' => $hash]);
    return ['sites' => $now, 'month' => $st->fetchAll(PDO::FETCH_COLUMN)];
}

/** Add or remove one website of a person's own licence and tell the OS. */
function le_site_change(PDO $pdo, int $userId, string $hash, string $host, bool $add): void
{
    $token = le_token($pdo);
    $pdo->beginTransaction();
    try {
        // The licence row is the lock: two quick clicks cannot pass the limit together.
        $st = $pdo->prepare('SELECT edition_id FROM licence WHERE hash = :h AND user_id = :u FOR UPDATE');
        $st->execute([':h' => $hash, ':u' => $userId]);
        $plan = le_plans($pdo)[(string) $st->fetchColumn()] ?? null;
        if ($plan === null || $plan['scan'] !== 'own') {
            throw new LeError('This licence has no website list.', 404, 'no_list');
        }
        $have = le_sites($pdo, $hash);
        if ($add) {
            if (in_array($host, $have['sites'], true)) {
                throw new LeError('This website is already on your list.', 409, 'have');
            }
            if (!in_array($host, $have['month'], true) && count($have['month']) >= (int) $plan['sites']) {
                throw new LeError("You have used your {$plan['sites']} websites for this month. New places open on the 1st.", 409, 'full');
            }
            $pdo->prepare('INSERT INTO licence_site (hash, host, added_at) VALUES (:h, :s, NOW())')->execute([':h' => $hash, ':s' => $host]);
        } else {
            $st = $pdo->prepare('UPDATE licence_site SET removed_at = NOW() WHERE hash = :h AND host = :s AND removed_at IS NULL');
            $st->execute([':h' => $hash, ':s' => $host]);
        }
        $rec = le_db('GET', 'licenses/' . $hash, null, $token);
        if (!is_array($rec)) {
            throw new LeError('This licence is not in the licence database.', 404, 'gone');
        }
        le_db('PATCH', 'licenses/' . $hash, ['policy' => le_policy($pdo, $plan, $hash)], $token);
        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
}

/** Write an edition's limits into the licences already given out. Returns how many. */
function le_apply_plan(PDO $pdo, string $edition): int
{
    $plan = le_plans($pdo)[$edition];
    $token = le_token($pdo);
    $st = $pdo->prepare('SELECT hash FROM licence WHERE edition_id = :e');
    $st->execute([':e' => $edition]);
    // Only records that exist: writing into a deleted one would bring the key back.
    $live = le_db('GET', 'licenses', null, $token, '?shallow=true');
    $done = 0;
    foreach (array_chunk(array_filter($st->fetchAll(PDO::FETCH_COLUMN), static fn ($h) => isset($live[$h])), 100) as $part) {
        $set = [];
        foreach ($part as $h) {
            $l = le_limits($pdo, $plan, $h);
            // A new monthly amount counts from the next month; what is left this month stays.
            $set += ["$h/max_tier" => $l['max_tier'], "$h/policy" => $l['policy'], "$h/credits/monthly" => le_monthly($plan),
                "$h/features/ai/cloud" => $l['features']['ai']['cloud'] ?? null, "$h/features/ai/byo" => $l['features']['ai']['byo'] ?? null];
        }
        le_db('PATCH', 'licenses', $set, $token);
        $done += count($part);
    }
    return $done;
}

/** Whether a licence can be used now, from its record in the licence database. */
function le_state(array $rec): string
{
    $exp = is_string($rec['expires'] ?? null) ? $rec['expires'] : '';
    $day = preg_match('/^\d{4}-\d\d-\d\d/', $exp) ? substr($exp, 0, 10) : null;
    return match (true) {
        $rec === [] => 'unpublished',
        ($rec['revoked'] ?? null) === true => 'revoked',
        $day !== null && $day < gmdate('Y-m-d') => 'expired',
        !in_array($rec['status'] ?? 'active', ['active', ''], true) => 'suspended',
        default => 'active',
    };
}

/** One licence as pages show it, read from the licence database. */
function le_view(PDO $pdo, array $row, bool $reveal = false): array
{
    $token = le_token($pdo);
    $h   = (string) $row['hash'];
    $rec = le_db('GET', 'licenses/' . $h, null, $token);
    $act = le_db('GET', 'activations/' . $h, null, $token);
    $pre = $act ? le_db('GET', 'presence/' . $h, null, $token) : null;
    $rec = is_array($rec) ? $rec : [];
    oa_note_record($pdo, $h, $rec);
    $ed  = isset(LE_EDITIONS[$rec['edition'] ?? '']) ? $rec['edition'] : $row['edition_id'];
    $exp = is_string($rec['expires'] ?? null) ? $rec['expires'] : null;
    $state = le_state($rec);
    $devices = [];
    foreach (is_array($act) ? $act : [] as $m => $a) {
        $m = (string) $m;
        $seen = $pre[$m]['ts'] ?? null;
        $devices[] = ['machine' => $m, 'name' => 'Computer ' . strtoupper(substr($m, 0, 6)), 'activated' => $a['activated'] ?? null,
            'last_seen' => is_string($seen) ? $seen : null, 'version' => (string) ($a['version'] ?? ''), 'blocked' => ($rec['devices'][$m]['blocked'] ?? null) === true];
    }
    usort($devices, static fn ($a, $b) => strcmp((string) $a['activated'], (string) $b['activated']));
    $out = ['hash' => $h, 'edition' => $ed, 'edition_label' => LE_EDITIONS[$ed]['label'] ?? $ed, 'state' => $state,
        'state_reason' => (string) ($rec[$state === 'revoked' ? 'revoked_reason' : 'status_reason'] ?? ''), 'issued' => $rec['created'] ?? $row['created'],
        'expires' => $exp, 'max_devices' => (int) ($rec['max_devices'] ?? 1), 'credits' => le_credits_left((array) ($rec['credits'] ?? [])),
        'credits_monthly' => (int) ($rec['credits']['monthly'] ?? 0), 'role' => in_array($rec['role'] ?? null, OA_ROLES, true) ? $rec['role'] : '',
        'key_hint' => (string) $row['key_hint'], 'devices' => $devices];
    return $reveal ? $out + ['key' => (string) le_open($row['key_box'], 'key:' . $h)] : $out;
}

function le_owned(PDO $pdo, int $userId, bool $reveal = false): array
{
    $st = $pdo->prepare('SELECT * FROM licence WHERE user_id = :u ORDER BY created DESC LIMIT 20');
    $st->execute([':u' => $userId]);
    $out = array_map(static fn ($r) => le_view($pdo, $r, $reveal), $st->fetchAll(PDO::FETCH_ASSOC));
    $order = ['active' => 0, 'suspended' => 1, 'unpublished' => 3, 'expired' => 4, 'revoked' => 5];
    usort($out, static fn ($a, $b) => $order[$a['state']] <=> $order[$b['state']]);
    return $out;
}

function le_phone_mark(string $phone): string
{
    return hash_hmac('sha256', 'free:' . $phone, (string) le_vault());
}

function le_free(PDO $pdo, array $person, array $licences): array
{
    $s = le_settings($pdo);
    $why = '';
    if (!le_ready($pdo)) {
        $why = 'soon';
    } elseif (!$s['free_on']) {
        $why = 'off';
    } elseif (array_filter($licences, static fn ($l) => $l['edition'] === 'student' && $l['state'] !== 'revoked')) {
        $why = 'has_one';
    } elseif (empty($person['phone'])) {
        $why = 'phone_required';
    } else {
        $st = $pdo->prepare('SELECT 1 FROM licence_free WHERE phone_mark = :p');
        $st->execute([':p' => le_phone_mark((string) $person['phone'])]);
        $why = $st->fetchColumn() ? 'used' : '';
    }
    return ['available' => $why === '', 'reason' => $why, 'edition_label' => LE_EDITIONS['student']['label'], 'credits' => 0, 'message' => [
        '' => '', 'soon' => 'Free keys open soon. Please check back shortly.', 'off' => 'Free licences are not given out at the moment.', 'has_one' => 'You already have your Free Edition licence.',
        'phone_required' => 'Verify your phone number first.', 'used' => 'This phone number already had its Free Edition licence.'][$why]];
}

/* -------------------------------------------------------- remote control */

/** The public web key of the spectranox-os Firebase project; '' = remote control is not available.
    Never in the OS image. It says which project to talk to and opens nothing by itself. */
function le_web_key(): string
{
    $v = getenv('SPECTRANOX_OS_WEB_KEY');
    $v = is_string($v) && $v !== '' ? $v : (guard_config()['security_os_web_key'] ?? '');
    return is_string($v) && preg_match('/^[A-Za-z0-9_-]{20,80}$/', $v) ? $v : '';
}

/** This person's area in the database, remote/<uid>. A laptop's own sign-in must use the same id. */
function le_uid(int $userId): string
{
    return 'spx-w' . $userId;
}

/** A sign-in for the person's own conversation page (REMOTE-CONTROL.md of the OS project, section 3):
    five minutes to use it, and it opens remote/<uid> only. app = may write messages, never conversations. */
function le_remote(PDO $pdo, int $userId): array
{
    $sa = le_ready($pdo) ? json_decode((string) le_open(le_settings($pdo)['service_box'], 'service'), true) : null;
    if (le_web_key() === '' || !is_array($sa)) {
        return ['ok' => false, 'reason' => 'unavailable'];
    }
    $token = le_token($pdo);
    $live  = array_filter(le_owned($pdo, $userId), static fn ($l) => $l['state'] === 'active');
    // Spectranox AI comes with the paid editions. The free one opens the page that shows what it does.
    $live = array_filter($live, static fn ($l) => $l['edition'] !== 'student');
    if ($live === []) {
        throw new LeError('Remote control needs a paid licence.', 403, 'no_licence');
    }
    $live = array_filter($live, static fn ($l) => le_db('GET', 'licenses/' . $l['hash'] . '/features/remote', null, $token) !== false);
    if ($live === []) {
        return ['ok' => false, 'reason' => 'off'];
    }
    $devices = [];
    foreach ($live as $l) {
        foreach ($l['devices'] as $d) {
            if (!$d['blocked']) {
                $devices[$d['machine']] = ['machine' => $d['machine'], 'name' => $d['name'], 'last_seen' => $d['last_seen'], 'blocked' => false];
            }
        }
    }
    return ['ok' => true, 'uid' => le_uid($userId), 'db' => le_db_url(), 'devices' => array_values($devices), 'custom_token' => le_sign_in($sa, $userId, ['app' => true])];
}

/** A Firebase custom token for one person's area, to be used within five minutes. */
function le_sign_in(array $sa, int $userId, array $claims): string
{
    $now = time();
    return le_jwt($sa, [
        'iss' => $sa['client_email'], 'sub' => $sa['client_email'], 'aud' => 'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit',
        'iat' => $now, 'exp' => $now + 300, 'uid' => le_uid($userId), 'claims' => $claims,
    ]);
}

/** A laptop proves its licence (device-remote.php, os-link.php). The proof is made from the licence
    key, which itself is never sent. An unknown licence and a wrong proof get the same error.
      reason   '' = the licence works and this machine uses it; else unavailable, no_account, blocked
               (also: licence not active, its owner disabled) or not_activated
      sa, user, rec   the service account, the licence's owner, the licence record; as far as it got */
function le_device_proof(PDO $pdo, string $hash, string $machine, string $proof): array
{
    $sa = le_ready($pdo) ? json_decode((string) le_open(le_settings($pdo)['service_box'], 'service'), true) : null;
    if (!is_array($sa)) {
        return ['reason' => 'unavailable'];
    }
    $st = $pdo->prepare('SELECT l.key_box, u.id, u.disabled_at FROM licence l LEFT JOIN users u ON u.id = l.user_id WHERE l.hash = :h');
    $st->execute([':h' => $hash]);
    $row = $st->fetch(PDO::FETCH_ASSOC) ?: [];
    $key = $row === [] ? null : le_open($row['key_box'], 'key:' . $hash);
    if ($key === null || !hash_equals(hash_hmac('sha256', 'spectranox-account-v1', $key), $proof)) {
        throw new LeError('This device could not prove its licence.', 403, 'proof_failed');
    }
    if (empty($row['id'])) {
        return ['reason' => 'no_account'];
    }
    $token = le_token($pdo);
    $rec   = le_db('GET', 'licenses/' . $hash, null, $token);
    $out   = ['sa' => $sa, 'user' => (int) $row['id'], 'rec' => $rec = is_array($rec) ? $rec : []];
    if ($row['disabled_at'] !== null || le_state($rec) !== 'active' || ($rec['devices'][$machine]['blocked'] ?? null) === true) {
        return ['reason' => 'blocked'] + $out;
    }
    return ['reason' => is_array(le_db('GET', "activations/$hash/$machine", null, $token)) ? '' : 'not_activated'] + $out;
}

/** The laptop's side of the same link: it proves its licence and gets a one-hour sign-in that may
    write only as this machine (REMOTE-CONTROL.md, section 3). */
function le_remote_device(PDO $pdo, string $hash, string $machine, string $proof): array
{
    if (le_web_key() === '') {
        return ['ok' => false, 'reason' => 'unavailable'];
    }
    $d = le_device_proof($pdo, $hash, $machine, $proof);
    if (in_array($d['reason'], ['unavailable', 'no_account', 'blocked'], true)) {
        return ['ok' => false, 'reason' => $d['reason']];
    }
    if (($d['rec']['features']['remote'] ?? null) === false) {
        return ['ok' => false, 'reason' => 'off'];
    }
    if ($d['reason'] !== '') {
        throw new LeError('This device has not activated this licence.', 403, 'not_activated');
    }
    $v   = getenv('SPECTRANOX_IDENTITY_URL');
    $url = (is_string($v) && le_local($v) ? rtrim($v, '/') : 'https://identitytoolkit.googleapis.com') . '/v1/accounts:signInWithCustomToken?key=' . le_web_key();
    [$status, $r] = le_http('POST', $url, (string) json_encode(['token' => le_sign_in($d['sa'], $d['user'], ['machine' => $machine]), 'returnSecureToken' => true]), ['Content-Type: application/json']);
    if ($status !== 200 || !is_string($r['idToken'] ?? null) || $r['idToken'] === '') {
        error_log("[spectranox] remote control: Google sign-in answered $status");
        return ['ok' => false, 'reason' => 'unavailable'];
    }
    return ['ok' => true, 'uid' => le_uid($d['user']), 'id_token' => $r['idToken'], 'expires' => (int) ($r['expiresIn'] ?? 3600), 'db' => le_db_url()];
}

/* ---------------------------------------------------------------- offers */

/* A lower price for an edition for some days, for everyone or for one person
   (2026-12-26). The Admin Center keeps the offers. A website that is its own
   licence server keeps a copy in licence_offer, filled from the Admin Center's
   file (Offers page, "File for the website", spectranox-offers.json) and
   answers "offers" and "offer-check" itself, with the same rules and the same
   answers as SITE-API.md of the Security OS project. Since 2026-12-27 the team also
   makes offers on the website (os-audience.php; source 'portal'), for everyone, for
   groups or for one account; who they are for is decided in _os_audience.php:
     - an offer holds from its first to its last day, days counted in India;
     - only while its price is lower than the normal price of that moment;
     - an offer for one person goes to nobody else, and wins over one for a group, which
       wins over one for everyone;
     - the price somebody pays is worked out here, never taken from a page or a link. */
const LE_OFFER_ID  = '/^[a-z0-9-]{1,32}$/';
const LE_OFFER_WHY = [
    'unknown'       => 'This offer is not available.',
    'ended'         => 'This offer has ended.',
    'not_started'   => 'This offer has not started yet.',
    'other_edition' => 'This offer is for another edition.',
    'not_yours'     => 'This offer is for another account.',
    'not_lower'     => 'This offer is not available at the moment.',
    'no_price'      => 'This edition has no price yet.',
];

/** Today in India, where the prices are in rupees and the day of an offer ends. */
function le_offer_today(): string
{
    return (new DateTimeImmutable('now', new DateTimeZone('Asia/Kolkata')))->format('Y-m-d');
}

/** Every offer in the website's own copy, as [id => row]. */
function le_offer_rows(PDO $pdo): array
{
    $out = [];
    foreach ($pdo->query('SELECT * FROM licence_offer ORDER BY created, id')->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $list = static function ($json): array {
            $v = json_decode((string) $json, true);
            return array_values(array_filter(is_array($v) ? $v : [], 'is_string'));
        };
        $out[$r['id']] = ['id' => (string) $r['id'], 'edition' => (string) $r['edition_id'], 'label' => (string) $r['label'], 'price_paise' => (int) $r['price_paise'],
            'starts' => $r['starts'], 'ends' => $r['ends'], 'scope' => (string) $r['scope'], 'source' => (string) $r['source'], 'created' => (string) $r['created'],
            'ended_at' => $r['ended_at'], 'group_ids' => (string) $r['group_ids'], 'user_id' => (int) $r['user_id'], 'devices' => $list($r['devices']), 'licences' => $list($r['licences'])];
    }
    return $out;
}

/** One offer as the plans screens and the pages get it. A name that the OS would not show, and the offer
    with it (an older one, or one of the Admin Center's file), is replaced by a plain one. */
function le_offer_public(array $row): array
{
    return ['id' => $row['id'], 'label' => oa_os_refuses($row['label']) === '' ? $row['label'] : OA_LABEL_PLAIN, 'price_paise' => $row['price_paise'], 'scope' => $row['scope']] + ($row['ends'] ? ['ends' => $row['ends']] : []);
}

/** '' when the offer holds today for this normal price, else why not (a key of LE_OFFER_WHY). */
function le_offer_usable(array $row, $normal, string $today): string
{
    return match (true) {
        oa_state($row, $today) === 'ended' => 'ended',
        oa_state($row, $today) === 'scheduled' => 'not_started',
        !is_int($normal) || $normal < 1 => 'no_price',
        $row['price_paise'] >= $normal => 'not_lower',
        default => '',
    };
}

/** The normal prices: the ones the caller sent, else the website's own list. */
function le_offer_prices(PDO $pdo, $given): array
{
    $prices = [];
    foreach ($pdo->query('SELECT edition_id, price_paise FROM licence_edition WHERE price_paise IS NOT NULL')->fetchAll(PDO::FETCH_KEY_PAIR) as $id => $p) {
        $prices[(string) $id] = (int) $p;
    }
    foreach (is_array($given) || is_object($given) ? (array) $given : [] as $id => $p) {
        if (is_int($p) && $p >= 1) {
            $prices[(string) $id] = $p;
        }
    }
    return $prices;
}

/** The computers a person's licences are in use on. Asked only when an offer names computers,
    and never an error: without an answer the person is simply not known by a computer. */
function le_offer_devices(PDO $pdo, array $licences): array
{
    static $known = [];
    $key = implode(',', $licences);
    if (isset($known[$key])) {
        return $known[$key];
    }
    $out = [];
    try {
        if ($licences && le_ready($pdo)) {
            $token = le_token($pdo);
            foreach ($licences as $h) {
                $act = le_db('GET', 'activations/' . $h, null, $token);
                foreach (is_array($act) ? array_keys($act) : [] as $m) {
                    $out[] = (string) $m;
                }
            }
        }
    } catch (Throwable $e) {
        $out = [];
    }
    return $known[$key] = $out;
}

/** Is this offer for the one who asks? $paying: the answer decides a price. Then only the
    signed-in person counts; a device id that only came with the request proves nothing. */
function le_offer_for(PDO $pdo, array $row, int $userId, string $device, bool $paying, ?array $who = null): bool
{
    if ($row['scope'] === 'all') {
        return true;
    }
    if ($row['source'] === 'portal') {
        return oa_includes($row, $who ?? oa_who($pdo, $userId, $device), $paying);
    }
    // From the Admin Center's file: a group or a person comes as computers and licences.
    if (!$paying && $device !== '' && in_array($device, $row['devices'], true)) {
        return true;
    }
    if ($userId < 1) {
        return false;
    }
    static $mine = [];
    if (!isset($mine[$userId])) {
        $st = $pdo->prepare('SELECT hash FROM licence WHERE user_id = :u ORDER BY hash LIMIT 50');
        $st->execute([':u' => $userId]);
        $mine[$userId] = $st->fetchAll(PDO::FETCH_COLUMN);
    }
    if (array_intersect($row['licences'], $mine[$userId])) {
        return true;
    }
    return $row['devices'] && array_intersect($row['devices'], le_offer_devices($pdo, $mine[$userId]));
}

/** "offers": for each edition the one offer that holds today for the one who asks. An offer
    for that person wins, then one for a group, then one for everyone; of several, the lowest price.
    $who: who asks, when the caller has looked already (oa_who). */
function le_offers(PDO $pdo, int $userId, string $device, $prices, ?array $who = null): array
{
    $today  = le_offer_today();
    $normal = le_offer_prices($pdo, $prices);
    $best   = [];
    $who  ??= oa_who($pdo, $userId, $device);
    foreach (le_offer_rows($pdo) as $row) {
        if (le_offer_usable($row, $normal[$row['edition']] ?? null, $today) !== '' || !le_offer_for($pdo, $row, $userId, $device, false, $who)) {
            continue;
        }
        $rank = [oa_rank($row['scope']), $row['price_paise'], $row['created'], $row['id']];
        if (!isset($best[$row['edition']]) || $rank < $best[$row['edition']][0]) {
            $best[$row['edition']] = [$rank, $row];
        }
    }
    return ['offers' => array_map(static fn ($b) => le_offer_public($b[1]), $best), 'prices' => $normal, 'today' => $today];
}

/** "offer-check": the price to charge for this edition when the buyer's link named this
    offer. "valid" false means: charge the normal price, and "message" says why. */
function le_offer_check(PDO $pdo, string $offer, string $edition, int $userId, $prices): array
{
    $normal = le_offer_prices($pdo, $prices)[$edition] ?? null;
    $out = ['valid' => false, 'edition' => $edition, 'list_paise' => $normal, 'price_paise' => $normal, 'offer' => null, 'reason' => '', 'message' => ''];
    $no  = static fn (string $why): array => ['reason' => $why, 'message' => LE_OFFER_WHY[$why]] + $out;
    $row = preg_match(LE_OFFER_ID, $offer) ? (le_offer_rows($pdo)[$offer] ?? null) : null;
    if ($row === null) {
        return $no('unknown');
    }
    if ($row['edition'] !== $edition) {
        return $no('other_edition');
    }
    if (!le_offer_for($pdo, $row, $userId, '', true)) {
        // Somebody else's offer is not described to a visitor: it "is not available".
        return $no($userId > 0 ? 'not_yours' : 'unknown');
    }
    $why = le_offer_usable($row, $normal, le_offer_today());
    if ($why !== '') {
        return $no($why);
    }
    return ['valid' => true, 'price_paise' => $row['price_paise'], 'offer' => le_offer_public($row)] + $out;
}

/** Replace the website's copy with the offers of the Admin Center's file. Nothing is changed
    unless the whole file is right; the offers made on the website itself stay. Returns how many offers are kept now. */
function le_offers_import(PDO $pdo, string $json): int
{
    $bad  = static fn (string $say = 'This is not the offers file. In the Admin Center: Offers, File for the website.') => throw new LeError($say, 422, 'bad_file');
    $file = json_decode($json, true);
    if (!is_array($file) || ($file['format'] ?? null) !== 1 || !is_array($file['offers'] ?? null) || !array_is_list($file['offers'])) {
        $bad();
    }
    if (count($file['offers']) > 500) {
        $bad('This file has more than 500 offers. End the old ones in the Admin Center first.');
    }
    $day = static function ($v) use ($bad): ?string {
        if ($v === null || $v === '') {
            return null;
        }
        $d = is_string($v) ? DateTime::createFromFormat('!Y-m-d', $v) : false;
        return $d !== false && $d->format('Y-m-d') === $v ? $v : $bad();
    };
    $ids = static function ($v, string $shape) use ($bad): string {
        $v = $v ?? [];
        if (!is_array($v) || count($v) > 2000 || array_filter($v, static fn ($x) => !is_string($x) || !preg_match($shape, $x))) {
            $bad();
        }
        return (string) json_encode(array_values(array_unique($v)));
    };
    $rows = [];
    foreach ($file['offers'] as $o) {
        $o = is_array($o) ? $o : $bad();
        $price = $o['price_paise'] ?? null;
        if (!is_string($o['id'] ?? null) || !preg_match(LE_OFFER_ID, $o['id']) || isset($rows[$o['id']])
            || !is_string($o['edition'] ?? null) || !preg_match('/^[a-z0-9_-]{1,40}$/', $o['edition'])
            // The name is shown as it is: plain letters, digits and a few signs, as the Admin Center allows.
            || !is_string($o['label'] ?? null) || !preg_match('/^[A-Za-z0-9 .,:;!?\'()\/+%-]{1,40}$/', $o['label'])
            || !is_int($price) || $price < 1 || $price > 1000000000
            || !in_array($o['scope'] ?? null, ['all', 'group', 'user'], true)) {
            $bad();
        }
        $user = $o['scope'] !== 'all'; // a group comes as the computers and licences it has now
        $rows[$o['id']] = [':i' => $o['id'], ':e' => $o['edition'], ':l' => $o['label'], ':p' => $price, ':s' => $day($o['starts'] ?? null), ':n' => $day($o['ends'] ?? null), ':c' => $o['scope'],
            ':d' => $user ? $ids($o['devices'] ?? null, '/^[0-9a-f]{24}$/') : null, ':k' => $user ? $ids($o['licences'] ?? null, '/^[0-9a-f]{32}$/') : null];
    }
    $pdo->beginTransaction();
    try {
        $pdo->exec("DELETE FROM licence_offer WHERE source = 'file'");
        $here = $pdo->query('SELECT id, label FROM licence_offer')->fetchAll(PDO::FETCH_KEY_PAIR);
        $st = $pdo->prepare("INSERT INTO licence_offer (id, edition_id, label, price_paise, starts, ends, scope, devices, licences, source) VALUES (:i, :e, :l, :p, :s, :n, :c, :d, :k, 'file')");
        foreach ($rows as $id => $r) {
            if (isset($here[$id])) {
                $bad("The offer {$here[$id]}, made on this website, has the same short name as one in the file. Delete it under Offers and messages, or rename the other one.");
            }
            $st->execute($r);
        }
        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
    return count($rows);
}

/** The same calls and answers as the Admin Center's website API: [status, answer]. */
function le_call(PDO $pdo, string $name, array $body): array
{
    try {
        if ($name === 'catalog') {
            $list = [];
            foreach (le_plans($pdo) as $id => $e) {
                $list[] = ['id' => $id] + $e;
            }
            return [200, ['editions' => $list, 'free' => ['enabled' => (bool) le_settings($pdo)['free_on'], 'edition' => 'student', 'credits' => 0],
                'requires' => ['fresh_sign_in_minutes' => LE_FRESH], 'recovery' => false]];
        }
        if ($name === 'picture') {
            return [200, []]; // the website keeps the picture itself
        }
        if ($name === 'offers' || $name === 'offer-check') {
            // The person is optional here: the public price page and a computer's plans screen name nobody.
            $uid    = is_array($body['person'] ?? null) ? (int) ($body['person']['id'] ?? 0) : 0;
            $device = is_string($body['device'] ?? null) && preg_match('/^[0-9a-f]{24}$/', strtolower(trim($body['device']))) ? strtolower(trim($body['device'])) : '';
            if ($name === 'offers') {
                return [200, le_offers($pdo, $uid, $device, $body['prices'] ?? null)];
            }
            return [200, le_offer_check($pdo, is_string($body['offer'] ?? null) ? $body['offer'] : '', is_string($body['edition'] ?? null) ? $body['edition'] : '', $uid, $body['prices'] ?? null)];
        }
        $p  = $body['person'] ?? [];
        $id = (int) ($p['id'] ?? 0);
        if ($id < 1) {
            throw new LeError('Please sign in again.', 403, 'sign_in_again');
        }
        $fresh = static function () use ($p): void {
            if (time() - (int) strtotime((string) ($p['signed_in_at'] ?? '')) > LE_FRESH * 60) {
                throw new LeError('Sign in again to continue.', 403, 'sign_in_again');
            }
        };
        if ($name === 'account') {
            return [200, ['created' => false, 'linked' => false]];
        }
        if ($name === 'licences') {
            $reveal = ($body['reveal'] ?? false) === true;
            if ($reveal) {
                $fresh();
            }
            $mine = le_owned($pdo, $id, $reveal);
            return [200, ['licences' => $mine, 'free' => le_free($pdo, $p, $mine)]];
        }
        if ($name === 'remote-token') {
            $fresh();
            return [200, le_remote($pdo, $id)];
        }
        if ($name === 'free') {
            $fresh();
            $mine = le_owned($pdo, $id, true);
            foreach ($mine as $l) {
                if ($l['edition'] === 'student' && $l['state'] !== 'revoked') {
                    return [200, ['licence' => $l, 'issued' => false]];
                }
            }
            $free = le_free($pdo, $p, $mine);
            if (!$free['available']) {
                throw new LeError($free['message'], $free['reason'] === 'used' ? 409 : 403, ['off' => 'free_off', 'soon' => 'free_off', 'used' => 'free_used'][$free['reason']] ?? $free['reason']);
            }
            $s = le_settings($pdo);
            if ((int) $pdo->query('SELECT COUNT(*) FROM licence_free WHERE made_at > NOW() - INTERVAL 1 DAY')->fetchColumn() >= (int) $s['free_daily']) {
                throw new LeError('No more free licences can be given out right now. Try again in a few hours.', 429, 'free_cap');
            }
            $pdo->beginTransaction();
            try {
                // The number is taken first: two clicks, or two accounts with one number, make one licence.
                $st = $pdo->prepare('INSERT IGNORE INTO licence_free (phone_mark, user_id) VALUES (:p, :u)');
                $st->execute([':p' => le_phone_mark((string) $p['phone']), ':u' => $id]);
                if ($st->rowCount() !== 1) {
                    throw new LeError('This phone number already had its Free Edition licence.', 409, 'free_used');
                }
                $made = le_issue($pdo, $id, 'student', null, 'free');
                $pdo->commit();
            } catch (Throwable $e) {
                $pdo->rollBack();
                throw $e;
            }
            $st = $pdo->prepare('SELECT * FROM licence WHERE hash = :h');
            $st->execute([':h' => $made['hash']]);
            return [200, ['licence' => le_view($pdo, $st->fetch(PDO::FETCH_ASSOC), true), 'issued' => true]];
        }
        return [403, ['error' => ['code' => 'recovery_off', 'message' => 'Recovery codes are not given out here. Contact support.']]];
    } catch (LeError $e) {
        return [$e->status, ['error' => ['code' => $e->slug, 'message' => $e->getMessage()]]];
    }
}

/** One change by the team to an existing licence. Returns what was done, for the log. */
function le_change(PDO $pdo, string $hash, string $what, array $in): string
{
    $why = trim(guard_str(is_scalar($in['note'] ?? null) ? (string) $in['note'] : '', 200));
    $now = le_now();
    $set = match ($what) {
        'suspend'  => ['status' => 'suspended', 'status_reason' => $why === '' ? null : $why],
        'resume'   => ['status' => null, 'status_reason' => null],
        'revoke'   => ['revoked' => true, 'revoked_at' => $now, 'revoked_reason' => $why === '' ? null : $why],
        'unrevoke' => ['revoked' => null, 'revoked_at' => null, 'revoked_reason' => null],
        'expires'  => ['expires' => le_date($in['expires'] ?? '')],
        'edition'  => (static function () use ($in, $pdo, $hash) {
            $e = le_plans($pdo)[is_string($in['edition'] ?? null) ? $in['edition'] : ''] ?? throw new LeError('Choose an edition.', 422, 'bad');
            return ['edition' => $in['edition'], 'max_devices' => $e['max_devices']] + le_limits($pdo, $e, $hash);
        })(),
        'devices'  => (static function () use ($in) {
            $n = filter_var($in['max_devices'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 1000]]);
            return $n === false ? throw new LeError('Enter how many computers, from 1 to 1000.', 422, 'bad') : ['max_devices' => $n];
        })(),
        'block', 'unblock' => preg_match('/^[a-f0-9]{24}$/', (string) ($in['machine'] ?? ''))
            ? ['devices/' . $in['machine'] . '/blocked' => $what === 'block'] : throw new LeError('Choose a computer.', 422, 'bad'),
        default => throw new LeError('Unknown action.', 400, 'bad'),
    };
    $token = le_token($pdo);
    $rec = le_db('GET', 'licenses/' . $hash, null, $token);
    if (!is_array($rec)) {
        throw new LeError('This licence is not in the licence database.', 404, 'gone');
    }
    if ($what === 'edition') {
        // A larger edition brings its online AI along at once; a smaller one
        // takes nothing away this month and gives less from the next one.
        $c = (array) ($rec['credits'] ?? []);
        $monthly = le_monthly(le_plans($pdo)[$in['edition']]);
        $old = (int) ($c['monthly'] ?? $c['granted'] ?? 0);
        $month = gmdate('Y-m');
        $set['credits/monthly'] = $monthly;
        if ($monthly !== null) {
            $set['credits/month'] = $month;
            if (!empty($c['monthly']) && ($c['month'] ?? '') !== $month) {
                $set += ['credits/balance' => $monthly, 'credits/granted' => $monthly, 'credits/used' => 0, 'credits/updated' => $now];
            } elseif ($monthly > $old) {
                $more = ['.sv' => ['increment' => $monthly - $old]];
                $set += ['credits/balance' => $more, 'credits/granted' => $more, 'credits/updated' => $now];
            }
        }
    }
    le_db('PATCH', 'licenses/' . $hash, $set, $token);
    oa_note_record($pdo, $hash, array_diff_key($set, array_filter($set, 'is_null')) + array_diff_key($rec, $set));
    if (in_array($what, ['revoke', 'block', 'suspend'], true)) {
        require_once __DIR__ . '/_os_link.php';
        match ($what) {
            'revoke'  => osl_end_device($pdo, $hash, null, 'licence'),
            'block'   => osl_end_device($pdo, $hash, (string) $in['machine'], 'blocked'),
            'suspend' => osl_pause_device($pdo, $hash),
        };
    }
    if ($what === 'edition') {
        $pdo->prepare('UPDATE licence SET edition_id = :e WHERE hash = :h')->execute([':e' => $in['edition'], ':h' => $hash]);
    }
    return ['suspend' => 'Paused', 'resume' => 'Resumed', 'revoke' => 'Cancelled', 'unrevoke' => 'Restored', 'expires' => 'Changed the end date of', 'edition' => 'Changed the edition of',
        'devices' => 'Changed the number of computers of', 'block' => 'Blocked a computer of', 'unblock' => 'Unblocked a computer of'][$what];
}

/** YYYY-MM-DD from today on, or null for no end date. */
function le_date($raw): ?string
{
    $t = trim(is_scalar($raw) ? (string) $raw : '');
    if ($t === '') {
        return null;
    }
    $d = DateTime::createFromFormat('!Y-m-d', $t, new DateTimeZone('UTC'));
    if ($d === false || $d->format('Y-m-d') !== $t || $t < gmdate('Y-m-d') || $t > '2100-01-01') {
        throw new LeError('Choose an end date in the future.', 422, 'bad_date');
    }
    return $t;
}
