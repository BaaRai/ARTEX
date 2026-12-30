<?php
/**
 * Spectranox — capture the contact details a portal account needs.
 *
 * A Google sign-in hands us an email and nothing else, and an email alone is
 * disposable enough that the portal was an open door for junk accounts. This
 * records a phone and a WhatsApp number against the signed-in account; until
 * both are present the portal will not let the account past the gate.
 *
 * GET   returns whether the signed-in account still needs them
 * POST  {phone, whatsapp}  saves them
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_codes.php';
guard_cors(['GET', 'POST']);

$pdo  = require __DIR__ . '/connection.php';
$user = guard_require_session($pdo);

/**
 * The phone number a Firebase ID token actually belongs to, or null.
 *
 * Mirrors verify_firebase_token() in login.php. accounts:lookup answers with
 * the account behind the token, and for an SMS verification that account
 * carries the verified phoneNumber in E.164.
 */
function verify_firebase_phone(string $idToken): ?string
{
    $apiKey = getenv('FIREBASE_WEB_API_KEY') ?: 'AIzaSyAPPUUMk2WVHj6iB46jZVh_Fw302yPzXYs';
    $url = 'https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' . urlencode($apiKey);

    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => json_encode(['idToken' => $idToken]),
        CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 8,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
    ]);
    $body   = curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($status !== 200 || !is_string($body)) {
        return null;
    }
    $account = json_decode($body, true)['users'][0] ?? null;
    if (!is_array($account) || empty($account['phoneNumber'])) {
        return null;
    }
    return (string) $account['phoneNumber'];
}

/**
 * Accepts the shapes people actually type: spaces, dashes, brackets and an
 * optional leading +. Stored normalised so two spellings of one number do not
 * become two accounts.
 */
function normalise_number(string $raw): ?string
{
    $digits = preg_replace('/[^\d+]/', '', $raw);
    if ($digits === null) {
        return null;
    }
    $digits = '+' === substr($digits, 0, 1) ? '+' . preg_replace('/\D/', '', $digits) : preg_replace('/\D/', '', $digits);
    $bare   = ltrim($digits, '+');
    // 7 is the shortest national number in use anywhere; 15 is the E.164 cap.
    if (strlen($bare) < 7 || strlen($bare) > 15) {
        return null;
    }
    return $digits;
}

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'GET') {
    $st = $pdo->prepare("SELECT phone, whatsapp FROM users WHERE id = :id");
    $st->execute([':id' => $user['id']]);
    $row = $st->fetch(PDO::FETCH_ASSOC) ?: [];
    guard_ok([
        'needs_contact' => trim((string) ($row['phone'] ?? '')) === '' || trim((string) ($row['whatsapp'] ?? '')) === '',
        'phone'         => $row['phone'] ?? '',
        'whatsapp'      => $row['whatsapp'] ?? '',
        'name'          => $user['name'],
        'email'         => $user['email'],
    ]);
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    guard_fail(405, 'Method not allowed.');
}

guard_rate_limit($pdo, 'save-contact', 12, 300);

$body     = guard_body();
$phone    = normalise_number(guard_str($body['phone'] ?? '', 40));
$whatsapp = normalise_number(guard_str($body['whatsapp'] ?? '', 40));

if ($phone === null) {
    guard_fail(422, 'Enter a valid phone number, including the country code.');
}
if ($whatsapp === null) {
    guard_fail(422, 'Enter a valid WhatsApp number, including the country code.');
}

/* The phone number must be one the caller has just proved they can receive an
   SMS on. The WhatsApp number is deliberately not held to the same standard:
   it is a delivery preference, while the phone number is the thing that makes
   the account reachable and is what the gate exists to establish. */
/* A WhatsApp code confirmed by phone-code.php (2026-12-23), or the older
   Firebase SMS token where no WhatsApp key is installed. */
$phoneProof = guard_str($body['phone_proof'] ?? '', 100);
$idToken    = guard_str($body['firebase_id_token'] ?? '', 4096);
$verifiedBy = 'SMS';
if ($phoneProof !== '') {
    if (!pv_consume_proof($pdo, $phoneProof, $phone)) {
        guard_log($pdo, $user, 'contact.verify_failed', [
            'category' => 'auth', 'level' => 'warning', 'target' => ['user', $user['id']],
            'summary'  => 'WhatsApp verification could not be confirmed',
        ]);
        guard_fail(401, 'That verification has expired. Request a new code and try again.');
    }
    $verifiedBy = 'WhatsApp';
} elseif (!code_by_whatsapp($pdo)) {
    // Codes go by e-mail only: the number is kept, but not as a proven one.
    $verifiedBy = '';
} else {
    if ($idToken === '') {
        guard_fail(422, 'Verify your phone number before saving it.');
    }
    $verifiedPhone = verify_firebase_phone($idToken);
    if ($verifiedPhone === null) {
        guard_log($pdo, $user, 'contact.verify_failed', [
            'category' => 'auth', 'level' => 'warning', 'target' => ['user', $user['id']],
            'summary'  => 'Phone verification could not be confirmed',
        ]);
        guard_fail(401, 'That verification has expired. Request a new code and try again.');
    }
    if (normalise_number($verifiedPhone) !== $phone) {
        guard_fail(422, 'The number you verified is not the number you entered.');
    }
}

try {
    /* One number, one account. Without this the gate is trivially bypassed by
       reusing the same number across throwaway Google addresses. */
    $dupe = $pdo->prepare(
        // Only the number just proven counts. The WhatsApp one is typed, not
        // proven: comparing it told anyone whose number has an account, and
        // let one person occupy another person's number.
        "SELECT id FROM users WHERE id <> :id AND phone = :p LIMIT 1"
    );
    $dupe->execute([':id' => $user['id'], ':p' => $phone]);
    if ($dupe->fetchColumn()) {
        guard_log($pdo, $user, 'contact.duplicate', [
            'category' => 'security', 'level' => 'notice', 'target' => ['user', $user['id']],
            'summary'  => 'Tried to register a number that belongs to another account',
        ]);
        guard_fail(409, 'That number is already registered to another account.');
    }

    $pdo->prepare(
        "UPDATE users SET phone = :p, whatsapp = :w, contact_verified_at = " . ($verifiedBy !== '' ? 'CURRENT_TIMESTAMP' : 'NULL') . " WHERE id = :id"
    )->execute([':p' => $phone, ':w' => $whatsapp, ':id' => $user['id']]);

    guard_log($pdo, $user, $verifiedBy !== '' ? 'contact.verified' : 'contact.saved', [
        'category' => 'auth', 'target' => ['user', $user['id']],
        'summary'  => $verifiedBy !== '' ? 'Phone verified by ' . $verifiedBy . ' and contact numbers saved' : 'Contact number saved without a code (codes go by e-mail only)',
    ]);

    guard_ok([
        'message'  => 'Thanks. Your workspace is ready.',
        'phone'    => $phone,
        'whatsapp' => $whatsapp,
    ]);
} catch (Throwable $e) {
    guard_fail(500, 'Could not save your details. Please try again.', $e);
}
