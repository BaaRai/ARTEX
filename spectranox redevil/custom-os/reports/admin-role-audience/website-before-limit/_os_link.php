<?php
declare(strict_types=1);

/* ==========================================================================
   Connected laptops (2026-12-26)

   A person who presses Upgrade or Account in Security OS arrives here already
   signed in, once they have connected that laptop to their account. The
   contract is WEBSITE-SIGN-IN.md of the Security OS project; os-link.php
   answers the laptop and the browser.

     os_link_ticket   one press of a button, from the ticket to the connection.
                      Every secret in it is stored as its SHA-256, works once
                      and ends by itself.
     os_link          laptop (and its system user) <-> website account
     os_link_session  the laptop session: its own sign-in, apart from
                      users.session_id, so no other device is signed out

   A laptop session opens very little: guard_user() treats it as signed out
   unless the endpoint called guard_allow_laptop(). It is checked again on
   every request: role, disabled account, changed password, ended link.

   Never log, e-mail or put in an answer that is not for it: a ticket, a
   connect value, a code, a laptop secret, a session.
   ========================================================================== */

if (realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__) {
    http_response_code(404);
    exit;
}

const OSL_TICKET_S  = 120;
const OSL_CODE_S    = 120;
const OSL_CONNECT_S = 600;
const OSL_IDLE_S    = 2 * 3600;
const OSL_MAX_S     = 12 * 3600;
const OSL_CHECK_S   = 600; // how often an open session looks the licence up again

/** What is stored of a secret. The secrets have 256 random bits, so no salt is needed. */
function osl_hash(string $secret): string
{
    return hash('sha256', $secret);
}

/** Where a button of Security OS leads, or null when it is not one of the known places. */
function osl_path(string $to): ?string
{
    if (preg_match('/^buy:([a-z]{1,40})(?::([a-z0-9-]{1,32}))?$/D', $to, $m)) {
        return '/portal/security-os/buy/' . $m[1] . (isset($m[2]) ? '?offer=' . $m[2] : '');
    }
    // There is no page of its own for credits: they come with an edition, so it opens the plans.
    return ['plans' => '/portal/security-os', 'credits' => '/portal/security-os', 'account' => '/portal/settings'][$to] ?? null;
}

/** The website's own address. Never taken from the request. */
function osl_site(): string
{
    foreach ([getenv('SPECTRANOX_SITE_URL'), guard_config()['site_url'] ?? null] as $u) {
        if (is_string($u) && preg_match('#^https?://[A-Za-z0-9.\-]+(:\d+)?/?$#D', $u)) {
            return rtrim($u, '/');
        }
    }
    return 'https://spectranox.in';
}

/** "asha@example.com" -> "a***@example.com" */
function osl_mask_email(string $email): string
{
    $at = strrpos($email, '@');
    return $at === false || $at === 0 ? '***' : mb_substr($email, 0, 1) . '***' . substr($email, $at);
}

/** "+919812345678" -> "******5678" */
function osl_mask_phone(?string $phone): ?string
{
    $d = (string) preg_replace('/\D/', '', (string) $phone);
    return $d === '' ? null : '******' . (strlen($d) > 7 ? substr($d, -4) : '');
}

/** The account as the database has it now, or null. */
function osl_person(PDO $pdo, int $userId): ?array
{
    $st = $pdo->prepare('SELECT id, name, email, role, privileges, password, disabled_at FROM users WHERE id = :i');
    $st->execute([':i' => $userId]);
    return $st->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** Why this account may not be opened from a laptop: 'disabled', 'staff' or ''. */
function osl_refused(array $person): string
{
    if (!empty($person['disabled_at'])) {
        return 'disabled';
    }
    return in_array((string) ($person['role'] ?? ''), ['', 'client'], true) && guard_privileges($person) === [] ? '' : 'staff';
}

/** Changes when the password does. */
function osl_password_mark(array $person): string
{
    return hash('sha256', 'os-link|' . $person['id'] . '|' . $person['password']);
}

/* ---------------------------------------------------------------- ending */

function osl_end(PDO $pdo, string $where, array $args, string $why): int
{
    $st = $pdo->prepare("SELECT l.id FROM os_link l WHERE l.ended_at IS NULL AND $where");
    $st->execute($args);
    $ids = array_map('intval', $st->fetchAll(PDO::FETCH_COLUMN));
    if ($ids === []) {
        return 0;
    }
    $in = implode(',', $ids);
    $pdo->prepare("UPDATE os_link SET ended_at = NOW(), ended_why = :w WHERE id IN ($in) AND ended_at IS NULL")->execute([':w' => $why]);
    $pdo->exec("UPDATE os_link_session SET ended_at = NOW() WHERE link_id IN ($in) AND ended_at IS NULL");
    return count($ids);
}

/** Everything of one person: password changed, account disabled, role changed, signed out everywhere. */
function osl_end_user(PDO $pdo, int $userId, string $why): int
{
    // A connection that is just being made must not come through either.
    $pdo->prepare('UPDATE os_link_ticket SET code_used_at = NOW() WHERE user_id = :u AND code_used_at IS NULL')->execute([':u' => $userId]);
    return osl_end($pdo, 'l.user_id = :u', [':u' => $userId], $why);
}

/** Everything of one licence, or of one computer of it. */
function osl_end_device(PDO $pdo, string $licence, ?string $machine, string $why): int
{
    return osl_end($pdo, 'l.licence_hash = :h' . ($machine === null ? '' : ' AND l.machine = :m'),
        [':h' => $licence] + ($machine === null ? [] : [':m' => $machine]), $why);
}

/** The licence is paused or has run out: nobody stays signed in, but the laptop stays connected. */
function osl_pause_device(PDO $pdo, string $licence): void
{
    $pdo->prepare('UPDATE os_link_session s JOIN os_link l ON l.id = s.link_id SET s.ended_at = NOW() WHERE l.licence_hash = :h AND s.ended_at IS NULL')
        ->execute([':h' => $licence]);
}

function osl_end_session(PDO $pdo, int $sessionId): void
{
    $pdo->prepare('UPDATE os_link_session SET ended_at = NOW() WHERE id = :i AND ended_at IS NULL')->execute([':i' => $sessionId]);
}

/* ----------------------------------------------------------------- links */

/** The working connection of this laptop with its person, or null. One that may not go on is ended here. */
function osl_link(PDO $pdo, string $laptopHash, string $machine): ?array
{
    $st = $pdo->prepare('SELECT * FROM os_link WHERE laptop_hash = :l AND machine = :m AND ended_at IS NULL ORDER BY id DESC LIMIT 1');
    $st->execute([':l' => $laptopHash, ':m' => $machine]);
    $link = $st->fetch(PDO::FETCH_ASSOC);
    if (!$link) {
        return null;
    }
    $person = osl_person($pdo, (int) $link['user_id']);
    $why = $person === null ? 'deleted' : osl_refused($person);
    if ($why === '' && !hash_equals((string) $link['password_mark'], osl_password_mark($person))) {
        $why = 'password';
    }
    if ($why !== '') {
        osl_end($pdo, 'l.id = :i', [':i' => $link['id']], $why);
        return null;
    }
    return $link + ['person' => $person];
}

/** A new laptop session: its token, shown once. */
function osl_session_start(PDO $pdo, array $link, string $edition): string
{
    $token = bin2hex(random_bytes(32));
    $pdo->prepare('INSERT INTO os_link_session (token_hash, link_id, edition_id, created_at, last_seen, checked_at) VALUES (:t, :l, :e, NOW(), NOW(), NOW())')
        ->execute([':t' => guard_token_hash($token), ':l' => $link['id'], ':e' => $edition]);
    $pdo->prepare('UPDATE os_link SET last_used_at = NOW() WHERE id = :i')->execute([':i' => $link['id']]);
    return $token;
}

/**
 * The person of a laptop session, or null. $use: the endpoint allows laptop sessions, so this
 * counts as use and the licence is looked up again now and then.
 */
function osl_session_user(PDO $pdo, string $tokenHash, bool $use): ?array
{
    $st = $pdo->prepare('SELECT s.id, s.link_id, s.edition_id, UNIX_TIMESTAMP(s.created_at) AS started, TIMESTAMPDIFF(SECOND, s.last_seen, NOW()) AS idle,
            TIMESTAMPDIFF(SECOND, s.checked_at, NOW()) AS checked, l.user_id, l.licence_hash, l.machine, l.password_mark
        FROM os_link_session s JOIN os_link l ON l.id = s.link_id AND l.ended_at IS NULL
        WHERE s.token_hash = :t AND s.ended_at IS NULL AND s.created_at > NOW() - INTERVAL ' . OSL_MAX_S . ' SECOND AND s.last_seen > NOW() - INTERVAL ' . OSL_IDLE_S . ' SECOND');
    $st->execute([':t' => $tokenHash]);
    $s = $st->fetch(PDO::FETCH_ASSOC);
    if (!$s) {
        return null;
    }
    $person = osl_person($pdo, (int) $s['user_id']);
    $why = $person === null ? 'deleted' : osl_refused($person);
    if ($why === '' && !hash_equals((string) $s['password_mark'], osl_password_mark($person))) {
        $why = 'password';
    }
    if ($why !== '') {
        osl_end($pdo, 'l.id = :i', [':i' => $s['link_id']], $why);
        return null;
    }
    if ($use && (int) $s['checked'] > OSL_CHECK_S) {
        $pdo->prepare('UPDATE os_link_session SET checked_at = NOW() WHERE id = :i')->execute([':i' => $s['id']]);
        if (!osl_licence_holds($pdo, (string) $s['licence_hash'], (string) $s['machine'])) {
            return null;
        }
    }
    if ($use && (int) $s['idle'] > 60) {
        $pdo->prepare('UPDATE os_link_session SET last_seen = NOW() WHERE id = :i')->execute([':i' => $s['id']]);
    }
    return ['id' => (int) $person['id'], 'name' => $person['name'], 'email' => $person['email'], 'role' => 'client', 'privileges' => '[]',
        'laptop' => ['id' => (int) $s['id'], 'link' => (int) $s['link_id'], 'started' => (int) $s['started'], 'edition' => (string) $s['edition_id']]];
}

/** Ends what must end when the Admin Center withdrew the licence or blocked the computer, which
    this website is not told. No answer from the licence database changes nothing. */
function osl_licence_holds(PDO $pdo, string $licence, string $machine): bool
{
    require_once __DIR__ . '/_licence_engine.php';
    try {
        if (!le_ready($pdo)) {
            return true;
        }
        $rec = le_db('GET', 'licenses/' . $licence, null, le_token($pdo));
        return osl_apply_state($pdo, $licence, $machine, is_array($rec) ? $rec : []);
    } catch (LeError $e) {
        return true;
    }
}

/** True while the licence and the computer may be used; otherwise ends or pauses what hangs on them. */
function osl_apply_state(PDO $pdo, string $licence, string $machine, array $rec): bool
{
    $state = le_state($rec);
    if (in_array($state, ['revoked', 'unpublished'], true)) {
        osl_end_device($pdo, $licence, null, 'licence');
        return false;
    }
    if (($rec['devices'][$machine]['blocked'] ?? null) === true) {
        osl_end_device($pdo, $licence, $machine, 'blocked');
        return false;
    }
    if ($state !== 'active') {
        osl_pause_device($pdo, $licence);
        return false;
    }
    return true;
}

/** Used tickets go after a day, ended sessions after a month. Ended links stay for the record. */
function osl_tidy(PDO $pdo): void
{
    $pdo->exec('DELETE FROM os_link_ticket WHERE created_at < NOW() - INTERVAL 1 DAY LIMIT 2000');
    $pdo->exec('DELETE FROM os_link_session WHERE created_at < NOW() - INTERVAL 30 DAY LIMIT 2000');
}
