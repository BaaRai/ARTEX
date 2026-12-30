<?php
declare(strict_types=1);

/* Two-step sign-in with an authenticator app (RFC 6238: six digits, 30 seconds,
   SHA-1, as Google Authenticator, Microsoft Authenticator and Authy use it).
   Included by login.php and two-step.php. 2026-12-24. */

if (realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__) {
    http_response_code(404);
    exit;
}

const TS_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function ts_new_secret(): string
{
    $s = '';
    for ($i = 0; $i < 32; $i++) {
        $s .= TS_ALPHABET[random_int(0, 31)];
    }
    return $s;
}

function ts_code(string $secret, int $step): string
{
    $bits = '';
    foreach (str_split($secret) as $c) {
        $bits .= str_pad(decbin((int) strpos(TS_ALPHABET, $c)), 5, '0', STR_PAD_LEFT);
    }
    $key = '';
    foreach (str_split($bits, 8) as $b) {
        if (strlen($b) === 8) {
            $key .= chr((int) bindec($b));
        }
    }
    $h = hash_hmac('sha1', pack('J', $step), $key, true);
    $o = ord($h[19]) & 15;
    $n = unpack('N', substr($h, $o, 4))[1] & 0x7FFFFFFF;
    return str_pad((string) ($n % 1000000), 6, '0', STR_PAD_LEFT);
}

/** The time step a code belongs to (one step of clock drift either way), or null. */
function ts_step(string $secret, string $code): ?int
{
    $now = intdiv(time(), 30);
    foreach ([$now, $now - 1, $now + 1] as $step) {
        if (hash_equals(ts_code($secret, $step), $code)) {
            return $step;
        }
    }
    return null;
}

/** 'app' or 'backup' when the code is right, else null. Every code works once. */
function ts_check(PDO $pdo, int $userId, string $typed): ?string
{
    $st = $pdo->prepare('SELECT two_step_secret, two_step_backup FROM users WHERE id = :i AND two_step_at IS NOT NULL');
    $st->execute([':i' => $userId]);
    $u = $st->fetch(PDO::FETCH_ASSOC);
    if (!$u) {
        return null;
    }
    $code = strtolower((string) preg_replace('/[^A-Za-z0-9]/', '', $typed));
    if (preg_match('/^\d{6}$/', $code)) {
        $step = ts_step((string) $u['two_step_secret'], $code);
        if ($step === null) {
            return null;
        }
        $up = $pdo->prepare('UPDATE users SET two_step_last = :s WHERE id = :i AND (two_step_last IS NULL OR two_step_last < :s2)');
        $up->execute([':s' => $step, ':s2' => $step, ':i' => $userId]);
        return $up->rowCount() === 1 ? 'app' : null;
    }
    $left = json_decode((string) $u['two_step_backup'], true) ?: [];
    $h = hash('sha256', $userId . '|' . $code);
    if (strlen($code) !== 10 || !in_array($h, $left, true)) {
        return null;
    }
    $up = $pdo->prepare('UPDATE users SET two_step_backup = :n WHERE id = :i AND two_step_backup = :o');
    $up->execute([':n' => json_encode(array_values(array_diff($left, [$h]))), ':i' => $userId, ':o' => $u['two_step_backup']]);
    return $up->rowCount() === 1 ? 'backup' : null;
}

/** Says "the first step was right" for five minutes. Dies when the password changes. */
function ts_ticket(PDO $pdo, int $userId, ?int $until = null): string
{
    $until ??= time() + 300;
    $st = $pdo->prepare('SELECT password FROM users WHERE id = :i');
    $st->execute([':i' => $userId]);
    return $userId . '.' . $until . '.' . hash_hmac('sha256', 'two-step|' . $userId . '|' . $until . '|' . $st->fetchColumn(), guard_secret($pdo, 'two_step_ticket'));
}

function ts_ticket_user(PDO $pdo, string $ticket): ?int
{
    if (!preg_match('/^(\d{1,10})\.(\d{10})\.[a-f0-9]{64}$/', $ticket, $m) || (int) $m[2] < time()) {
        return null;
    }
    return hash_equals(ts_ticket($pdo, (int) $m[1], (int) $m[2]), $ticket) ? (int) $m[1] : null;
}
