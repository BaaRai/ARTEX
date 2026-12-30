<?php
/**
 * Spectranox — password reset.
 *
 * POST action=request  {email}                 issue a reset link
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
require_once __DIR__ . '/_phone_verify.php';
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

/** Answer now; what follows runs in the background where the server allows it. */
function reset_answer(PDO $pdo, bool $mailWorks, ?string $localLink = null): void
{
    $wa = pv_wa_key() !== '' && pv_setting('whatsapp_reset_template', 'SPECTRANOX_WA_RESET_TEMPLATE') !== '';
    $where = $mailWorks ? ($wa ? 'e-mail, and to its verified WhatsApp number' : 'e-mail') : ($wa ? 'WhatsApp, if its number is verified' : '');
    http_response_code(200);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode([
        'success'  => true,
        'sent'     => $where !== '',
        'mail'     => $mailWorks,
        'whatsapp' => $wa,
        'message'  => $where !== ''
            ? 'If that address has an account, a reset link is on its way by ' . $where . '. It works for one hour.'
            : 'We cannot send e-mail right now. Please write to contact@spectranox.in and we will help you sign in.',
    ] + ($localLink !== null ? ['local_link' => $localLink] : []), JSON_UNESCAPED_SLASHES);
    if (function_exists('fastcgi_finish_request')) {
        fastcgi_finish_request();
    } elseif (function_exists('litespeed_finish_request')) {
        litespeed_finish_request();
    }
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
        $st = $pdo->prepare("SELECT id, name, phone, contact_verified_at FROM users WHERE email = :em LIMIT 1");
        $st->execute([':em' => $email]);
        $user = $st->fetch(PDO::FETCH_ASSOC);

        if ($user) {
            // Any earlier unused link stops working the moment a new one is asked for.
            $pdo->prepare("UPDATE password_reset SET used_at = CURRENT_TIMESTAMP WHERE user_id = :u AND used_at IS NULL")
                ->execute([':u' => $user['id']]);

            $token = reset_issue($pdo, (int) $user['id']);
            $link = reset_base_url() . '/reset-password?token=' . $token;
            $name = $user['name'] ?: 'there';

            $subject = 'Reset your Spectranox password';
            $text = "Hi $name,\n\n"
                  . "Someone asked to reset the password on your Spectranox account. If that was you, "
                  . "open the link below within the next hour:\n\n$link\n\n"
                  . "If it was not you, ignore this email. Your password has not changed and the link "
                  . "will expire on its own.\n\n— Spectranox";

            /* Overridable per deployment. The literals remain the fallback
               because they are the addresses this business actually uses;
               deriving them from the request host would produce a From: on a
               domain with no mailbox, which fails SPF and lands in spam. */
            $fromAddr = getenv('SPECTRANOX_MAIL_FROM') ?: 'no-reply@spectranox.in';
            $replyTo  = getenv('SPECTRANOX_MAIL_REPLY_TO') ?: 'contact@spectranox.in';

            $headers = 'From: Spectranox <' . $fromAddr . ">\r\n"
                     . 'Reply-To: ' . $replyTo . "\r\n"
                     . "Content-Type: text/plain; charset=utf-8\r\n";

            $sent = @mail($email, $subject, $text, $headers);

            /* mail() needs a mail server. This computer has none: the person
               sitting at it gets the link on the page instead. Everywhere else
               the link is never shown and never written to a log. */
            reset_mail_state($pdo, $sent);
            $waTo = !empty($user['contact_verified_at']) && $user['phone']
                ? pv_wa_number((string) pv_normalise((string) $user['phone'])) : null;
            reset_answer($pdo, $sent, !$sent && guard_is_this_computer() ? '/reset-password?token=' . $token : null);

            $wa = ['ok' => false, 'error' => 'no-verified-number'];
            if ($waTo !== null) {
                $wa = pv_wa_key() === '' || pv_setting('whatsapp_reset_template', 'SPECTRANOX_WA_RESET_TEMPLATE') === ''
                    ? ['ok' => false, 'error' => 'not-configured']
                    : pv_send_reset_link($waTo, (string) $name, reset_issue($pdo, (int) $user['id'], true));
            }
            guard_log($pdo, ['id' => $user['id'], 'email' => $email], 'password_reset.requested', [
                'category' => 'auth', 'level' => $sent || $wa['ok'] ? 'info' : 'warning',
                'target'   => ['user', $user['id']],
                'summary'  => 'Password reset link requested: e-mail ' . ($sent ? 'sent' : 'not sent') . ', WhatsApp ' . ($wa['ok'] ? 'sent' : 'not sent (' . $wa['error'] . ')'),
            ]);
        } else {
            reset_answer($pdo, reset_mail_state($pdo));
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

    if (mb_strlen($password) < 8) {
        guard_fail(422, 'Use at least 8 characters.');
    }
    if (mb_strlen($password) > 200) {
        guard_fail(422, 'That password is too long.');
    }
    /* A length floor alone lets "12345678" through, which is the single most
       common password in every breach corpus. */
    if (!preg_match('/[A-Za-z]/', $password) || !preg_match('/\d/', $password)) {
        guard_fail(422, 'Include at least one letter and one number.');
    }

    $row = reset_row($pdo, $token);
    if (!$row) {
        guard_log($pdo, null, 'password_reset.bad_token', [
            'category' => 'security', 'level' => 'warning',
            'summary'  => 'Password reset attempted with an expired, used or unknown link',
        ]);
        guard_fail(410, 'That reset link has expired or has already been used.');
    }

    try {
        $pdo->beginTransaction();

        $pdo->prepare("UPDATE users SET password = :p WHERE id = :id")
            ->execute([':p' => password_hash($password, PASSWORD_DEFAULT), ':id' => $row['user_id']]);
        // Opening the emailed link proves the address (2026-12-11). The
        // WhatsApp link proves the phone only.
        if (!$row['by_wa']) try {
            $pdo->prepare("UPDATE users SET email_verified_at = COALESCE(email_verified_at, NOW()) WHERE id = :id")
                ->execute([':id' => $row['user_id']]);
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
