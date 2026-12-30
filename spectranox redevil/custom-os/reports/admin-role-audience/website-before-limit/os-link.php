<?php
declare(strict_types=1);

/* Opening the website already signed in, from Security OS (2026-12-26).
   Contract: WEBSITE-SIGN-IN.md of the Security OS project. See _os_link.php.

   POST, JSON in and out. Errors: {error: {code, message}}.

   From the laptop, with the licence proof of device-remote.php (key_hash, machine, token) and "laptop":
     ticket {to, port}   -> {ok, url, linked}
     finish {code}       -> {ok, name, email}      only now is the laptop connected
     status              -> {ok, linked, name?, email?}
     unlink              -> {ok}

   From the browser:
     open {ticket}       -> {state: signed_in, session_id, to, name, email, current?}
                            {state: connect, connect, to} | {state: sign_in, to} (the laptop cannot listen)
                            session_id is '' when this browser is signed in to the same account already;
                            current {name, email} is another account this browser is signed in to
   With a full session (a laptop session gets 401 confirm_needed):
     connect {connect}   -> {return}               the browser goes there, to the person's own laptop
     check {connect}     -> {done}                 did the laptop finish it?
     laptops             -> {laptops: [{id, name, connected_at, last_used_at}]}
     remove {id}         -> {laptops} */

require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_licence_engine.php';
require_once __DIR__ . '/_os_link.php';
guard_cors(['POST']);
header('Cache-Control: no-store, private');

function ol_no(int $status, string $code, string $message): never
{
    guard_json($status, ['error' => ['code' => $code, 'message' => $message]]);
    exit;
}

/** Refuses once a counter is full, else counts this request. */
function ol_limit(PDO $pdo, string $bucket, int $limit, int $seconds): void
{
    if (guard_rate_exceeded($pdo, $bucket, $limit, $seconds)) {
        header('Retry-After: ' . $seconds);
        ol_no(429, 'throttled', 'Too many tries. Please wait a few minutes and try again.');
    }
    guard_rate_record($pdo, $bucket);
}

/** After the answer is sent. Never fails or slows the request. */
function ol_mail(array $person, string $subject, string $text): void
{
    if (guard_is_local_host()) {
        return;
    }
    register_shutdown_function(static function () use ($person, $subject, $text): void {
        foreach (['fastcgi_finish_request', 'litespeed_finish_request'] as $f) {
            if (function_exists($f)) {
                $f();
                break;
            }
        }
        require_once __DIR__ . '/_codes.php';
        $name = guard_header_text((string) $person['name'], 80);
        if (!code_mail((string) $person['email'], $subject, 'Hi ' . ($name === '' ? 'there' : $name) . ",\n\n$text\n\nSpectranox")) {
            error_log('[spectranox] connected laptops: the e-mail was not taken');
        }
    });
}

/** The person's connected laptops, as their account page shows them. */
function ol_laptops(PDO $pdo, int $userId): array
{
    $st = $pdo->prepare('SELECT id, machine, created_at, last_used_at FROM os_link WHERE user_id = :u AND ended_at IS NULL ORDER BY id DESC LIMIT 50');
    $st->execute([':u' => $userId]);
    return array_map(static fn ($l) => ['id' => (int) $l['id'], 'name' => 'Computer ' . strtoupper(substr((string) $l['machine'], 0, 6)),
        'connected_at' => $l['created_at'], 'last_used_at' => $l['last_used_at']], $st->fetchAll(PDO::FETCH_ASSOC));
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    ol_no(405, 'bad_request', 'Method not allowed.');
}
$https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https' || (int) ($_SERVER['SERVER_PORT'] ?? 0) === 443;
$here  = strtolower(trim((string) preg_replace('/:\d+$/', '', (string) ($_SERVER['HTTP_HOST'] ?? '')), '[]'));
if (!$https && !(guard_is_loopback_request() && in_array($here, ['localhost', '127.0.0.1', '::1'], true))) {
    ol_no(403, 'https_needed', 'This works over a secure connection only.');
}

$in = json_decode((string) file_get_contents('php://input', false, null, 0, 4097), true);
if (!is_array($in)) {
    ol_no(400, 'bad_request', 'The request could not be read.');
}
$hex = static fn (string $k, int $n): string => is_string($in[$k] ?? null) && preg_match('/^[0-9a-f]{' . $n . '}$/D', $in[$k]) ? $in[$k]
    : ol_no(400, 'bad_request', 'The request is not complete.');
$action = is_string($in['action'] ?? null) ? $in['action'] : '';

try {
    $pdo = require __DIR__ . '/connection.php';
    $ip  = guard_ip_key(guard_client_ip());
    if (random_int(1, 50) === 1) {
        osl_tidy($pdo);
        $pdo->exec('DELETE FROM rate_limit WHERE created_at < (NOW() - INTERVAL 1 DAY)');
    }

    /* ------------------------------------------------------ from the laptop */
    if (in_array($action, ['ticket', 'finish', 'status', 'unlink'], true)) {
        [$licence, $machine, $proof, $laptop] = [$hex('key_hash', 32), $hex('machine', 24), $hex('token', 64), osl_hash($hex('laptop', 64))];
        $path = $action === 'ticket' ? (osl_path(is_string($in['to'] ?? null) ? $in['to'] : '') ?? ol_no(400, 'bad_request', 'This page is not known.')) : '';
        $port = $action === 'ticket' ? ($in['port'] ?? null) : 0;
        if (!is_int($port) || ($port !== 0 && ($port < 1024 || $port > 65535))) {
            ol_no(400, 'bad_request', 'The request is not complete.');
        }
        $code = $action === 'finish' ? osl_hash($hex('code', 64)) : '';

        // Per laptop first: one that keeps asking must not shut out the others behind its address.
        ol_limit($pdo, 'os-link|' . $action . '|' . substr($laptop, 0, 40), 30, 300);
        ol_limit($pdo, 'os-link-ip|' . $ip, 600, 300);

        $d = le_device_proof($pdo, $licence, $machine, $proof);
        if ($d['reason'] === 'unavailable') {
            ol_no(503, 'unavailable', 'This does not work right now. Please try again later.');
        }
        if ($d['reason'] !== '') {
            if (isset($d['rec'])) {
                osl_apply_state($pdo, $licence, $machine, $d['rec']);
            }
            if ($d['reason'] === 'not_activated') {
                osl_end_device($pdo, $licence, $machine, 'removed');
                ol_no(403, 'not_activated', 'This device has not activated this licence.');
            }
            ol_no(403, 'licence_inactive', 'This licence cannot be used on this computer right now.');
        }
        $link = osl_link($pdo, $laptop, $machine);

        if ($action === 'ticket') {
            $ticket = bin2hex(random_bytes(32));
            $pdo->prepare('INSERT INTO os_link_ticket (ticket_hash, laptop_hash, licence_hash, machine, edition_id, dest, port, created_at, expires_at)
                    VALUES (:t, :l, :h, :m, :e, :d, :p, NOW(), NOW() + INTERVAL ' . OSL_TICKET_S . ' SECOND)')
                ->execute([':t' => osl_hash($ticket), ':l' => $laptop, ':h' => $licence, ':m' => $machine,
                    ':e' => isset(LE_EDITIONS[$d['rec']['edition'] ?? '']) ? $d['rec']['edition'] : '', ':d' => $path, ':p' => $port]);
            guard_json(200, ['ok' => true, 'url' => osl_site() . '/os#t=' . $ticket, 'linked' => $link !== null]);
        }

        if ($action === 'status') {
            guard_json(200, ['ok' => true, 'linked' => $link !== null] + ($link === null ? [] : ['name' => (string) $link['person']['name'], 'email' => osl_mask_email((string) $link['person']['email'])]));
        }

        if ($action === 'unlink') {
            // By the laptop secret alone, so a connection that no longer counts is cleared as well.
            if (osl_end($pdo, 'l.laptop_hash = :l', [':l' => $laptop], 'laptop') > 0 && $link !== null) {
                guard_log($pdo, $link['person'], 'os_link.removed', ['category' => 'security', 'level' => 'notice', 'target' => ['user', $link['user_id']], 'summary' => 'Disconnected a laptop, on the laptop itself']);
                ol_mail($link['person'], 'A laptop was disconnected from your Spectranox account', 'A laptop with Spectranox Security OS was disconnected from your account. It no longer opens the website signed in as you.');
            }
            guard_json(200, ['ok' => true]);
        }

        /* finish: the code came back to the very laptop that asked. All in one
           transaction, and the row is taken before anything is made from it. */
        $whose = $pdo->prepare('SELECT user_id FROM os_link_ticket WHERE code_hash = :c AND laptop_hash = :l');
        $whose->execute([':c' => $code, ':l' => $laptop]);
        $whose = (int) $whose->fetchColumn();
        $pdo->beginTransaction();
        // The account's row is the lock: a password change at the same moment comes before or after, never between.
        $pdo->prepare('SELECT id FROM users WHERE id = :u FOR UPDATE')->execute([':u' => $whose]);
        $st = $pdo->prepare('UPDATE os_link_ticket SET code_used_at = NOW()
            WHERE code_hash = :c AND laptop_hash = :l AND licence_hash = :h AND machine = :m AND code_used_at IS NULL AND code_expires_at > NOW()');
        $st->execute([':c' => $code, ':l' => $laptop, ':h' => $licence, ':m' => $machine]);
        if ($st->rowCount() !== 1) {
            $pdo->rollBack();
            ol_no(403, 'code_ended', 'This could not be confirmed in time. Please open the website from Security OS again.');
        }
        $st = $pdo->prepare('SELECT id, user_id, password_mark FROM os_link_ticket WHERE code_hash = :c');
        $st->execute([':c' => $code]);
        $t = $st->fetch(PDO::FETCH_ASSOC);
        $person = osl_person($pdo, (int) $t['user_id']);
        if ($person === null || osl_refused($person) !== '' || !hash_equals((string) $t['password_mark'], osl_password_mark($person))) {
            $pdo->commit(); // the code stays used
            ol_no(403, 'account_refused', 'This account cannot be connected to a laptop.');
        }
        osl_end($pdo, 'l.laptop_hash = :l', [':l' => $laptop], 'replaced');
        $pdo->prepare('INSERT INTO os_link (user_id, laptop_hash, licence_hash, machine, password_mark, created_at) VALUES (:u, :l, :h, :m, :p, NOW())')
            ->execute([':u' => $person['id'], ':l' => $laptop, ':h' => $licence, ':m' => $machine, ':p' => $t['password_mark']]);
        $pdo->prepare('UPDATE os_link_ticket SET link_id = :i WHERE id = :t')->execute([':i' => (int) $pdo->lastInsertId(), ':t' => $t['id']]);
        $pdo->commit();
        guard_log($pdo, $person, 'os_link.connected', ['category' => 'security', 'level' => 'notice', 'target' => ['user', $person['id']], 'summary' => 'Connected a laptop to the account (Computer ' . strtoupper(substr($machine, 0, 6)) . ')']);
        ol_mail($person, 'A laptop was connected to your Spectranox account', "A laptop with Spectranox Security OS was connected to your account. From now on it opens the website signed in as you.\n\n"
            . 'If this was not you, open Your account, Sign-in & security on ' . osl_site() . ', remove the laptop and change your password.');
        guard_json(200, ['ok' => true, 'name' => (string) $person['name'], 'email' => osl_mask_email((string) $person['email'])]);
    }

    /* ----------------------------------------------------- from the browser */
    if ($action === 'open') {
        $ticket = osl_hash($hex('ticket', 64));
        ol_limit($pdo, 'os-link-open|' . substr($ticket, 0, 40), 5, 600);
        ol_limit($pdo, 'os-link-open-ip|' . $ip, 120, 300);
        $st = $pdo->prepare('UPDATE os_link_ticket SET used_at = NOW() WHERE ticket_hash = :t AND used_at IS NULL AND expires_at > NOW()');
        $st->execute([':t' => $ticket]);
        if ($st->rowCount() !== 1) {
            ol_no(410, 'ticket_ended', 'This link has been used or is too old. Press the button in Security OS again.');
        }
        $st = $pdo->prepare('SELECT * FROM os_link_ticket WHERE ticket_hash = :t');
        $st->execute([':t' => $ticket]);
        $t = $st->fetch(PDO::FETCH_ASSOC);
        guard_allow_laptop();
        $now  = guard_user($pdo);
        $link = osl_link($pdo, (string) $t['laptop_hash'], (string) $t['machine']);

        if ($link !== null) {
            // The laptop may have got a new licence since: what ends that licence must end this link.
            if ($link['licence_hash'] !== $t['licence_hash']) {
                $pdo->prepare('UPDATE os_link SET licence_hash = :h WHERE id = :i')->execute([':h' => $t['licence_hash'], ':i' => $link['id']]);
            }
            $p    = $link['person'];
            $out  = ['state' => 'signed_in', 'session_id' => '', 'to' => $t['dest'], 'name' => (string) $p['name'], 'email' => osl_mask_email((string) $p['email'])];
            $full = $now !== null && !isset($now['laptop']);
            if ($full && (int) $now['id'] === (int) $p['id']) {
                guard_json(200, $out); // keeps the session it has, which opens more
            }
            if ($now !== null && !$full) {
                osl_end_session($pdo, $now['laptop']['id']); // its place in the browser is taken by the new one
            }
            $out['session_id'] = osl_session_start($pdo, $link, (string) $t['edition_id']);
            guard_log($pdo, $p, 'login.laptop', ['category' => 'auth', 'target' => ['user', $p['id']], 'summary' => 'Opened the website from a connected laptop']);
            guard_json(200, $out + ($full ? ['current' => ['name' => (string) $now['name'], 'email' => osl_mask_email((string) $now['email'])]] : []));
        }
        if ((int) $t['port'] === 0) {
            guard_json(200, ['state' => 'sign_in', 'to' => $t['dest']]);
        }
        /* Counted from the ticket, as the laptop's own ten minutes are, so the
           person is never sent back to a laptop that has stopped listening. */
        $connect = bin2hex(random_bytes(32));
        $pdo->prepare('UPDATE os_link_ticket SET connect_hash = :c, connect_expires_at = created_at + INTERVAL ' . (OSL_CONNECT_S - 10) . ' SECOND WHERE id = :i')
            ->execute([':c' => osl_hash($connect), ':i' => $t['id']]);
        guard_json(200, ['state' => 'connect', 'connect' => $connect, 'to' => $t['dest']]);
    }

    if (in_array($action, ['connect', 'check', 'laptops', 'remove'], true)) {
        // Not opted in: a laptop session is answered confirm_needed by guard_user().
        $user = guard_user($pdo) ?? ol_no(401, 'sign_in', 'Please sign in to continue.');
        $uid  = (int) $user['id'];

        if ($action === 'connect') {
            $connect = osl_hash($hex('connect', 64));
            ol_limit($pdo, 'os-link-connect|' . $uid, 20, 3600);
            // Read again: a team member without two-step sign-in looks like a client in the session.
            $person = osl_person($pdo, $uid);
            if ($person === null || osl_refused($person) !== '') {
                ol_no(403, 'account_refused', 'Team accounts cannot be connected to a laptop.');
            }
            $code = bin2hex(random_bytes(32));
            $st = $pdo->prepare('UPDATE os_link_ticket SET connect_used_at = NOW(), user_id = :u, password_mark = :p, code_hash = :c, code_expires_at = NOW() + INTERVAL ' . OSL_CODE_S . ' SECOND
                WHERE connect_hash = :h AND connect_used_at IS NULL AND connect_expires_at > NOW()');
            $st->execute([':u' => $uid, ':p' => osl_password_mark($person), ':c' => osl_hash($code), ':h' => $connect]);
            if ($st->rowCount() !== 1) {
                ol_no(410, 'connect_ended', 'This took too long. Press the button in Security OS again.');
            }
            $st = $pdo->prepare('SELECT port FROM os_link_ticket WHERE connect_hash = :h');
            $st->execute([':h' => $connect]);
            guard_json(200, ['return' => 'http://127.0.0.1:' . (int) $st->fetchColumn() . '/done?code=' . $code]);
        }
        if ($action === 'check') {
            ol_limit($pdo, 'os-link-check|' . $uid, 120, 600);
            $st = $pdo->prepare('SELECT 1 FROM os_link_ticket t JOIN os_link l ON l.id = t.link_id AND l.ended_at IS NULL WHERE t.connect_hash = :h AND t.user_id = :u');
            $st->execute([':h' => osl_hash($hex('connect', 64)), ':u' => $uid]);
            guard_json(200, ['done' => (bool) $st->fetchColumn()]);
        }
        if ($action === 'remove') {
            ol_limit($pdo, 'os-link-remove|' . $uid, 60, 3600);
            if (osl_end($pdo, 'l.id = :i AND l.user_id = :u', [':i' => is_int($in['id'] ?? null) ? $in['id'] : 0, ':u' => $uid], 'person') > 0) {
                guard_log($pdo, $user, 'os_link.removed', ['category' => 'security', 'level' => 'notice', 'target' => ['user', $uid], 'summary' => 'Removed a connected laptop from the account']);
                ol_mail($user, 'A laptop was removed from your Spectranox account', 'A connected laptop was removed from your account. It no longer opens the website signed in as you.');
            }
        }
        guard_json(200, ['laptops' => ol_laptops($pdo, $uid)]);
    }

    ol_no(400, 'bad_request', 'Unknown action.');
} catch (LeError $e) {
    if (isset($pdo) && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    if ($e->slug === 'proof_failed') {
        // The proof has 256 bits, so it cannot be guessed; only the log needs a limit.
        if (!guard_rate_exceeded($pdo, 'os-link-refused|' . $ip, 3, 3600)) {
            guard_rate_record($pdo, 'os-link-refused|' . $ip);
            guard_log($pdo, null, 'os_link.refused', ['category' => 'security', 'level' => 'warning', 'summary' => 'A laptop could not prove its licence to open the website']);
        }
        ol_no(403, 'proof_failed', $e->getMessage());
    }
    error_log('[spectranox] connected laptops: ' . $e->getMessage());
    ol_no(503, 'unavailable', 'This does not work right now. Please try again later.');
} catch (Throwable $e) {
    if (isset($pdo) && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    error_log('[spectranox] connected laptops: ' . $e->getMessage() . ' in ' . basename($e->getFile()) . ':' . $e->getLine());
    ol_no(500, 'unavailable', 'This does not work right now. Please try again later.');
}
