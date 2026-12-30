<?php
declare(strict_types=1);

/* How codes reach people (2026-12-24). A super admin chooses it in the portal
   (Security, Protection); it is kept in security_setting as `code_way`:

     whatsapp   WhatsApp only (the default: the server's e-mail does not work)
     email      e-mail only
     either     both are sent, one of them is enough
     both       sign-up asks for both; a password reset still needs only one

   Used by signup.php, phone-code.php, save-contact-details.php and
   password-reset.php. Needs connection.php to have run (it loads the shield). */

require_once __DIR__ . '/_phone_verify.php';

const CODE_WAYS = ['whatsapp', 'email', 'either', 'both'];

function code_way(PDO $pdo): string
{
    $w = shield_setting($pdo, 'code_way');
    return in_array($w, CODE_WAYS, true) ? $w : 'whatsapp';
}

function code_by_whatsapp(PDO $pdo): bool
{
    return code_way($pdo) !== 'email';
}

function code_by_email(PDO $pdo): bool
{
    return code_way($pdo) !== 'whatsapp';
}

function code_new(): string
{
    return str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
}

/** Keep a new code for $for: a number, or "reset:<user id>". Only the newest works. */
function code_store(PDO $pdo, string $for, string $code): void
{
    pv_ensure_table($pdo);
    $pdo->prepare("UPDATE phone_verification SET used_at = NOW() WHERE phone = :p AND used_at IS NULL")->execute([':p' => $for]);
    $pdo->prepare(
        "INSERT INTO phone_verification (phone, code_hash, expires_at, requested_ip)
         VALUES (:p, :h, DATE_ADD(NOW(), INTERVAL " . PV_CODE_TTL_MIN . " MINUTE), :ip)"
    )->execute([':p' => $for, ':h' => pv_code_hash($for, $code), ':ip' => guard_client_ip()]);
}

/** ['id' => row or 0, 'right' => bool, 'left' => tries left]. id 0 = nothing to compare with.
    The try is taken before the code is compared, so a burst cannot share one. */
function code_try(PDO $pdo, string $for, string $code): array
{
    pv_ensure_table($pdo);
    $st = $pdo->prepare(
        "SELECT id, code_hash, attempts FROM phone_verification
         WHERE phone = :p AND used_at IS NULL AND expires_at > NOW() ORDER BY id DESC LIMIT 1"
    );
    $st->execute([':p' => $for]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    $try = $pdo->prepare("UPDATE phone_verification SET attempts = attempts + 1 WHERE id = :id AND attempts < " . PV_MAX_TRIES . " AND used_at IS NULL");
    $try->execute([':id' => (int) ($row['id'] ?? 0)]);
    if (!$row || $try->rowCount() !== 1) {
        return ['id' => 0, 'right' => false, 'left' => 0];
    }
    return [
        'id'    => (int) $row['id'],
        'right' => hash_equals((string) $row['code_hash'], pv_code_hash($for, $code)),
        'left'  => max(0, PV_MAX_TRIES - (int) $row['attempts'] - 1),
    ];
}

/** Spend a right code on a number. The proof for the next step, or null if it was just spent. */
function code_proof(PDO $pdo, int $id): ?string
{
    $proof = bin2hex(random_bytes(24));
    $st = $pdo->prepare("UPDATE phone_verification SET used_at = NOW(), verified_at = NOW(), proof_hash = :h WHERE id = :id AND used_at IS NULL");
    $st->execute([':h' => hash('sha256', $proof), ':id' => $id]);
    return $st->rowCount() === 1 ? $proof : null;
}

/** Spend a right code that leads to no proof. */
function code_spend(PDO $pdo, int $id): bool
{
    $st = $pdo->prepare("UPDATE phone_verification SET used_at = NOW() WHERE id = :id AND used_at IS NULL");
    $st->execute([':id' => $id]);
    return $st->rowCount() === 1;
}

/** Plain text from the site's own address. True only says this server took it. */
function code_mail(string $to, string $subject, string $text): bool
{
    /* The literals are the addresses this business uses; an address made from
       the request's host would have no mailbox, fail SPF and land in spam. */
    $from  = getenv('SPECTRANOX_MAIL_FROM') ?: 'no-reply@spectranox.in';
    $reply = getenv('SPECTRANOX_MAIL_REPLY_TO') ?: 'contact@spectranox.in';
    return @mail($to, $subject, $text, 'From: Spectranox <' . $from . ">\r\n" . 'Reply-To: ' . $reply . "\r\nContent-Type: text/plain; charset=utf-8\r\n");
}

/** The address of an account has just been proven for the first time. Whoever
    made the account may be somebody else, and their number could now reset the
    password: it goes, and the portal asks for one again. With two-step sign-in
    on, the person still has to pass that, so nothing is taken away. */
function code_drop_number(PDO $pdo, int $userId): bool
{
    $st = $pdo->prepare("UPDATE users SET phone = NULL, whatsapp = NULL, contact_verified_at = NULL WHERE id = :id AND two_step_at IS NULL");
    $st->execute([':id' => $userId]);
    return $st->rowCount() === 1;
}
