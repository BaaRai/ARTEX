<?php
/**
 * Spectranox — password reset.
 *
 * POST action=request  {email}                 issue a reset link
 * POST action=code     {email, code}           the WhatsApp code -> a token
 * POST action=verify   {token}                 is this link still usable
 * POST action=confirm  {token, password}       set the new password
 *
 * Two things drive the design here:
 *
 *  - The response to a reset request is identical whether or not the address
 *    has an account. Saying "no such user" turns this endpoint into a way to
 *    find out who banks with you.
 *  - Only a hash of the token is stored. Someone who reads this table cannot
 *    reset anyone's password with what they find.
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_codes.php';
require_once __DIR__ . '/_os_link.php';
guard_cors(['POST']);

$pdo = require __DIR__ . '/connection.php';

const RESET_TTL_MINUTES = 60;

/**
 * Where the emailed link should point. NEVER built from the Host header
 * (2026-12-11 security review: "Host: evil.example" made the email carry a
 * live reset token to the attacker's site). In order:
 *   1. SPECTRANOX_SITE_URL environment variable,
 *   2. 'site_url' in config.local.php,
 *   3. a fixed allow-list: the live domains, plus the local dev addresses
 *      only when the request comes from this machine. The request's Origin
 *      picks one of them when it matches; otherwise the first is used.
 */
function reset_base_url(): string
{
    $valid = static fn ($u) => is_string($u) && preg_match('#^https?://[A-Za-z0-9.\-]+(:\d+)?$#', rtrim($u, '/'));
    $env = getenv('SPECTRANOX_SITE_URL');
    if ($valid($env)) {
        return rtrim((string) $env, '/');
    }
    $cfg = guard_config()['site_url'] ?? null;
    if ($valid($cfg)) {
        return rtrim((string) $cfg, '/');
    }
    $allow = ['https://spectranox.in', 'https://www.spectranox.in'];
    if (guard_is_loopback_request()) {
        $allow = array_merge(['http://localhost:5176', 'http://localhost'], $allow);
    }
    $origin = rtrim((string) ($_SERVER['HTTP_ORIGIN'] ?? ''), '/');
    if ($origin !== '' && in_array($origin, $allow, true)) {
        return $origin;
    }
    return $allow[0];
}

/* Did the last e-mail leave this server? Kept so the answer can say that
   e-mail is not working, in the same words for every address: an answer that
   differs per address would tell a stranger who has an account. */
function reset_mail_state(PDO $pdo, ?bool $works = null): bool
{
    try {
        if ($works !== null) {
            $pdo->prepare("INSERT INTO schema_meta (meta_key, meta_value) VALUES ('mail_down', :v) ON DUPLICATE KEY UPDATE meta_value = VALUES(meta_value)")
                ->execute([':v' => $works ? '0' : '1']);
            return $works;
        }
        return $pdo->query("SELECT meta_value FROM schema_meta WHERE meta_key = 'mail_down'")->fetchColumn() !== '1';
    } catch (Throwable $e) {
        return $works ?? true;
    }
}

/** One new link. Stored hashed; a WhatsApp link is hashed with its own prefix
    so that using it never counts as proof of the e-mail address. */
function reset_issue(PDO $pdo, int $userId, bool $whatsapp = false): string
{
    $token = bin2hex(random_bytes(32));
    $pdo->prepare(
        "INSERT INTO password_reset (user_id, token_hash, expires_at, requested_ip)
         VALUES (:u, :h, DATE_ADD(NOW(), INTERVAL :ttl MINUTE), :ip)"
    )->execute([
        ':u'   => $userId,
        ':h'   => hash('sha256', ($whatsapp ? 'wa|' : '') . $token),
        ':ttl' => RESET_TTL_MINUTES,
        ':ip'  => guard_client_ip(),
    ]);
    return $token;
}

/** Answer now; what follows runs in the background where the server allows it.
    $here is only filled for a person at this very computer. */
function reset_answer(PDO $pdo, bool $mailWorks, array $here = []): void
{
    $wa   = code_by_whatsapp($pdo) && pv_channel() === 'whatsapp';
    $mail = code_by_email($pdo) && $mailWorks;
    http_response_code(200);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode([
        'success'  => true,
        'sent'     => $wa || $mail,
        'mail'     => $mail,
        'whatsapp' => $wa,
        'message'  => $wa && $mail
            ? 'If that address has an account, a code is on its way to its verified WhatsApp number, and a link by e-mail. Either one works.'
            : ($wa ? 'If that address has an account, a code is on its way to its verified WhatsApp number.'
            : ($mail ? 'If that address has an account, a reset link is on its way by e-mail. It works for one hour.'
            : 'We cannot send codes right now. Please write to contact@spectranox.in and we will help you sign in.')),
    ] + $here, JSON_UNESCAPED_SLASHES);
    if (function_exists('fastcgi_finish_request')) {
        fastcgi_finish_request();
    } elseif (function_exists('litespeed_finish_request')) {
        litespeed_finish_request();
    } else {
        @ob_flush();
        flush();
    }
    ignore_user_abort(true);
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    guard_fail(405, 'Method not allowed.');
}

$body   = guard_body();
$action = guard_str($body['action'] ?? '', 20);

// ------------------------------------------------------------- request -----
if ($action === 'request') {
    $email = strtolower(guard_str($body['email'] ?? '', 190));

    // Tight limit: this endpoint sends mail on someone else's behalf.
    guard_rate_limit($pdo, 'reset-request', 5, 900);

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        guard_fail(422, 'Enter a full e-mail address.');
    }

    try {
        /* The answer goes out before the address is looked up, so neither its
           words nor its speed say whether there is an account. Only somebody at
           this very computer waits, for the link that is shown to them. */
        $here = guard_is_this_computer();
        if (!$here) {
            reset_answer($pdo, reset_mail_state($pdo));
        }
        // Three links per address in 15 minutes, from however many places.
        $perAddress = 'reset-addr|' . hash('sha256', $email);
        if (guard_rate_exceeded($pdo, $perAddress, 3, 900)) {
            if ($here) {
                reset_answer($pdo, reset_mail_state($pdo));
            }
            guard_log($pdo, ['email' => $email], 'password_reset.flood', ['category' => 'security', 'level' => 'warning',
                'summary' => 'Many password resets asked for one address; no more links are sent for 15 minutes']);
            exit;
        }
        guard_rate_record($pdo, $perAddress);
        $st = $pdo->prepare("SELECT id, name, phone, contact_verified_at FROM users WHERE email = :em LIMIT 1");
        $st->execute([':em' => $email]);
        $user = $st->fetch(PDO::FETCH_ASSOC);

        if ($user) {
            // Any earlier unused link stops working the moment a new one is asked for.
            $pdo->prepare("UPDATE password_reset SET used_at = CURRENT_TIMESTAMP WHERE user_id = :u AND used_at IS NULL")
                ->execute([':u' => $user['id']]);

            $name = $user['name'] ?: 'there';
            $sent = false;
            $shown = [];
            if (code_by_email($pdo)) {
                $token = reset_issue($pdo, (int) $user['id']);
                $link = reset_base_url() . '/reset-password?token=' . $token;
                $sent = code_mail($email, 'Reset your Spectranox password', "Hi $name,\n\n"
                    . "Someone asked to reset the password on your Spectranox account. If that was you, "
                    . "open the link below within the next hour:\n\n$link\n\n"
                    . "If it was not you, ignore this email. Your password has not changed and the link "
                    . "will expire on its own.\n\n— Spectranox");
                reset_mail_state($pdo, $sent);
                /* mail() needs a mail server. This computer has none: the person
                   sitting at it gets the link on the page instead. Everywhere else
                   the link is never shown and never written to a log. */
                if ($here && !$sent) {
                    $shown['local_link'] = '/reset-password?token=' . $token;
                }
            }

            $wa = ['ok' => false, 'error' => 'switched-off'];
            if (code_by_whatsapp($pdo)) {
                $waTo = !empty($user['contact_verified_at']) && $user['phone']
                    ? pv_wa_number((string) pv_normalise((string) $user['phone'])) : null;
                $day = 'reset-wa-day|' . (int) $user['id'];
                if ($waTo === null) {
                    $wa['error'] = 'no-verified-number';
                } elseif (guard_rate_exceeded($pdo, $day, 8, 86400)) {
                    $wa['error'] = 'too-many-today';
                } else {
                    guard_rate_record($pdo, $day);
                    $code = code_new();
                    code_store($pdo, 'reset:' . (int) $user['id'], $code);
                    if (pv_test_mode()) {
                        $wa = ['ok' => true, 'error' => ''];
                        $shown['test_code'] = $code;
                    } else {
                        $wa = pv_send_whatsapp($waTo, (string) $name, $code);
                    }
                }
            }
            if ($here) {
                reset_answer($pdo, $sent, $shown);
            }
            guard_log($pdo, ['id' => $user['id'], 'email' => $email], 'password_reset.requested', [
                'category' => 'auth', 'level' => $sent || $wa['ok'] ? 'info' : 'warning',
                'target'   => ['user', $user['id']],
                'summary'  => 'Password reset requested: e-mail ' . ($sent ? 'sent' : (code_by_email($pdo) ? 'not sent' : 'not sent (switched-off)')) . ', WhatsApp ' . ($wa['ok'] ? 'sent' : 'not sent (' . $wa['error'] . ')'),
            ]);
        } else {
            if ($here) {
                reset_answer($pdo, reset_mail_state($pdo));
            }
            guard_log($pdo, ['email' => $email], 'password_reset.unknown_email', [
                'category' => 'auth', 'level' => 'notice',
                'summary'  => 'Password reset requested for an address with no account',
                'meta'     => ['attempted_email' => $email],
            ]);
        }
        exit;
    } catch (Throwable $e) {
        error_log('[spectranox] reset request failed: ' . $e->getMessage());
        if (!headers_sent()) {
            guard_fail(500, 'Could not send the reset link. Please try again.');
        }
        exit;
    }
}

// ---------------------------------------------------------------- code -----
/* The same answer for a wrong code, an old one and an address without an
   account: a different one would tell a stranger who has an account. */
if ($action === 'code') {
    guard_rate_limit($pdo, 'reset-code', 15, 900);
    $email = strtolower(guard_str($body['email'] ?? '', 190));
    $code  = (string) preg_replace('/\D/', '', guard_str($body['code'] ?? '', 12));
    $wrong = 'That code is not right, or it has expired. Check WhatsApp, or ask for a new one.';
    if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($code) !== 6) {
        guard_fail(422, 'Enter the 6-digit code we sent on WhatsApp.');
    }
    try {
        $st = $pdo->prepare("SELECT id, email FROM users WHERE email = :em LIMIT 1");
        $st->execute([':em' => $email]);
        $user = $st->fetch(PDO::FETCH_ASSOC);
        $try = code_by_whatsapp($pdo) ? code_try($pdo, 'reset:' . (int) ($user['id'] ?? 0), $code) : ['id' => 0, 'right' => false];
        if (!$user || !$try['right'] || !code_spend($pdo, $try['id'])) {
            guard_log($pdo, ['email' => $email], 'password_reset.code_wrong', [
                'category' => 'auth', 'level' => 'warning', 'summary' => 'Password reset: wrong or expired WhatsApp code',
            ]);
            guard_fail(422, $wrong);
        }
        guard_ok(['token' => reset_issue($pdo, (int) $user['id'], true)]);
    } catch (Throwable $e) {
        guard_fail(500, 'Could not check the code. Please try again.', $e);
    }
}

/** Resolve a raw token to its live reset row, or null. */
function reset_row(PDO $pdo, string $token): ?array
{
    if (!preg_match('/^[a-f0-9]{64}$/i', $token)) {
        return null;
    }
    $st = $pdo->prepare(
        "SELECT r.id, r.user_id, r.token_hash = :h2 AS by_wa, u.email, u.name
         FROM password_reset r
         JOIN users u ON u.id = r.user_id
         WHERE r.token_hash IN (:h, :h3) AND r.used_at IS NULL AND r.expires_at > NOW()
         LIMIT 1"
    );
    $wa = hash('sha256', 'wa|' . $token);
    $st->execute([':h' => hash('sha256', $token), ':h2' => $wa, ':h3' => $wa]);
    return $st->fetch(PDO::FETCH_ASSOC) ?: null;
}

// -------------------------------------------------------------- verify -----
if ($action === 'verify') {
    $row = reset_row($pdo, guard_str($body['token'] ?? '', 80));
    if (!$row) {
        guard_fail(410, 'That reset link has expired or has already been used.');
    }
    guard_ok(['email' => $row['email'], 'name' => $row['name']]);
}

// ------------------------------------------------------------- confirm -----
if ($action === 'confirm') {
    guard_rate_limit($pdo, 'reset-confirm', 10, 900);

    $token    = guard_str($body['token'] ?? '', 80);
    $password = (string) ($body['password'] ?? '');


    $row = reset_row($pdo, $token);
    if (!$row) {
        guard_log($pdo, null, 'password_reset.bad_token', [
            'category' => 'security', 'level' => 'warning',
            'summary'  => 'Password reset attempted with an expired, used or unknown link',
        ]);
        guard_fail(410, 'That reset link has expired or has already been used.');
    }
    if (($weak = guard_password_problem($password, (string) $row['email'])) !== null) {
        guard_fail(422, $weak);
    }

    /* The codes table is made the first time a code is needed. Without this a
       site that has never sent one could not change a password (2026-12-27).
       Before the transaction: creating a table would commit it. */
    pv_ensure_table($pdo);
    try {
        $pdo->beginTransaction();

        $pdo->prepare("UPDATE users SET password = :p, password_temp_until = NULL WHERE id = :id")
            ->execute([':p' => password_hash($password, PASSWORD_DEFAULT), ':id' => $row['user_id']]);
        // Opening the emailed link proves the address (2026-12-11). The
        // WhatsApp link proves the phone only.
        if (!$row['by_wa']) try {
            $first = $pdo->prepare("UPDATE users SET email_verified_at = NOW() WHERE id = :id AND email_verified_at IS NULL");
            $first->execute([':id' => $row['user_id']]);
            if ($first->rowCount() === 1) {
                code_drop_number($pdo, (int) $row['user_id']);
            }
        } catch (Throwable $e) {}

        /* Claim the token atomically: of two requests racing with the same
           link, only the one that flips used_at gets to change the password. */
        $claim = $pdo->prepare("UPDATE password_reset SET used_at = CURRENT_TIMESTAMP WHERE id = :id AND used_at IS NULL");
        $claim->execute([':id' => $row['id']]);
        if ($claim->rowCount() !== 1) {
            $pdo->rollBack();
            guard_fail(410, 'That reset link has expired or has already been used.');
        }

        /* Signing every existing session out is the point of a reset: if the
           account was taken over, the attacker's session dies here. Any other
           unused link for the account dies with it. */
        guard_session_end($pdo, (int) $row['user_id']);
        osl_end_user($pdo, (int) $row['user_id'], 'password'); // and every connected laptop
        $pdo->prepare("UPDATE phone_verification SET used_at = NOW() WHERE phone = :p AND used_at IS NULL")->execute([':p' => 'reset:' . (int) $row['user_id']]);
        $pdo->prepare("UPDATE password_reset SET used_at = CURRENT_TIMESTAMP WHERE user_id = :u AND used_at IS NULL")
            ->execute([':u' => $row['user_id']]);

        $pdo->commit();
        guard_log($pdo, ['id' => $row['user_id'], 'email' => $row['email']], 'password_reset.completed', [
            'category' => 'auth',
            'target'   => ['user', $row['user_id']],
            'summary'  => 'Password changed with a reset link; all sessions signed out',
        ]);
        guard_ok(['message' => 'Password updated. You can sign in with it now.']);
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        guard_fail(500, 'Could not update the password. Please try again.', $e);
    }
}

guard_fail(400, 'Unknown action.');
