<?php
declare(strict_types=1);

// ----- Headers / CORS -----
require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_codes.php';
guard_cors(['POST']);

/**
 * The phone number a Firebase ID token actually belongs to, or null.
 *
 * Identity Toolkit answers with the account behind the token; for an SMS
 * verification that account carries the confirmed phoneNumber in E.164.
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

/** Digits only, with an optional leading +, so two spellings are one number. */
function signup_normalise_number(string $raw): ?string
{
    $digits = preg_replace('/[^\d+]/', '', $raw);
    if ($digits === null) {
        return null;
    }
    $digits = '+' === substr($digits, 0, 1)
        ? '+' . preg_replace('/\D/', '', $digits)
        : preg_replace('/\D/', '', $digits);
    $bare = ltrim($digits, '+');
    if (strlen($bare) < 7 || strlen($bare) > 15) {
        return null;
    }
    return $digits;
}

function respond(int $code, bool $success, string $message, array $data = []): void
{
    http_response_code($code);
    echo json_encode(array_merge(['success' => $success, 'message' => $message], $data));
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    respond(405, false, 'Method not allowed.');
}

$raw  = file_get_contents('php://input');
$data = json_decode((string) $raw, true);
if (!is_array($data)) {
    $data = $_POST;
}

$clean = static fn ($v) => trim(strip_tags(is_scalar($v) ? (string) $v : ''));

/* --------------------------------------------------------------------------
   Email ownership (2026-12-11 security review)

   Which codes are asked for is a super admin's choice, see _codes.php.

   POST {action:'send_email_code', email} mails a 6-digit code (15 minutes).
   The final signup must carry it as email_code. Without this anyone could
   register someone else's address, and the account would later be handed
   to whoever proved that address another way.
-------------------------------------------------------------------------- */
const SIGNUP_CODE_TTL_MIN = 15;
const SIGNUP_CODE_MAX_TRIES = 5;

/* A try is taken before the code is compared, in one statement: many guesses
   sent at the same moment used to read the same count and all be allowed. */
function signup_take_try(PDO $pdo, int $id): bool
{
    $st = $pdo->prepare("UPDATE email_verification SET attempts = attempts + 1 WHERE id = :id AND attempts < " . SIGNUP_CODE_MAX_TRIES . " AND used_at IS NULL");
    $st->execute([':id' => $id]);
    return $st->rowCount() === 1;
}

/** The code was right: that was not a wrong try. */
function signup_give_back(PDO $pdo, int $id): void
{
    $pdo->prepare("UPDATE email_verification SET attempts = GREATEST(attempts, 1) - 1 WHERE id = :id")->execute([':id' => $id]);
}

function signup_code_hash(string $email, string $code): string
{
    return hash('sha256', strtolower($email) . '|' . $code);
}

if ((is_scalar($data['action'] ?? null) ? (string) $data['action'] : '') === 'send_email_code') {
    $codeEmail = strtolower($clean($data['email'] ?? ''));
    if (!filter_var($codeEmail, FILTER_VALIDATE_EMAIL) || strlen($codeEmail) > 100) {
        respond(422, false, 'A valid email address is required.');
    }
    try {
        $pdo = require __DIR__ . '/connection.php';
        if (!code_by_email($pdo)) {
            respond(403, false, 'Codes are sent on WhatsApp. Please reload the page and try again.');
        }
        guard_rate_limit($pdo, 'signup-email-code', 5, 900);
        // And per address, so one inbox cannot be flooded from many IPs.
        $addrBucket = 'signup-code-addr|' . hash('sha256', $codeEmail);
        if (guard_rate_exceeded($pdo, $addrBucket, 3, 900)) {
            header('Retry-After: 900');
            respond(429, false, 'A code was sent to this address several times already. Please check your inbox or wait a few minutes.');
        }
        guard_rate_record($pdo, $addrBucket);

        $code = code_new();
        // Only the newest code works.
        $pdo->prepare("UPDATE email_verification SET used_at = NOW() WHERE email = :e AND used_at IS NULL")
            ->execute([':e' => $codeEmail]);
        $pdo->prepare(
            "INSERT INTO email_verification (email, code_hash, expires_at, requested_ip)
             VALUES (:e, :h, DATE_ADD(NOW(), INTERVAL :ttl MINUTE), :ip)"
        )->execute([':e' => $codeEmail, ':h' => signup_code_hash($codeEmail, $code), ':ttl' => SIGNUP_CODE_TTL_MIN, ':ip' => guard_client_ip()]);

        $text = "Your Spectranox verification code is: $code\n\n"
              . "Enter it on the sign-up page within " . SIGNUP_CODE_TTL_MIN . " minutes.\n\n"
              . "If you did not ask to create an account, ignore this email.\n\n— Spectranox";
        $sent = code_mail($codeEmail, 'Your Spectranox verification code', $text);
        if (!$sent && guard_is_loopback_request() && guard_is_local_host()) {
            // A local XAMPP box has no mail server. Never logged anywhere else.
            error_log('[spectranox] signup email code (local only) for ' . $codeEmail . ': ' . $code);
        }
        guard_log($pdo, ['email' => $codeEmail], 'signup.email_code', [
            'category' => 'auth',
            'summary'  => 'Sign-up email code requested' . ($sent ? ' and emailed' : ' (mail not sent)'),
        ]);
        if (!$sent && !(guard_is_loopback_request() && guard_is_local_host())) {
            // The same for every address: it says nothing about an account.
            respond(502, false, 'We cannot send e-mail right now. Please try again later or write to us.');
        }
        respond(200, true, 'We sent a 6-digit code to ' . $codeEmail . '. It expires in ' . SIGNUP_CODE_TTL_MIN . ' minutes.', [
            'expires_in' => SIGNUP_CODE_TTL_MIN * 60,
        ] + (!$sent && guard_is_loopback_request() && guard_is_local_host() ? ['test_code' => $code] : []));
    } catch (Throwable $e) {
        error_log('[spectranox] signup email code failed: ' . $e->getMessage());
        respond(500, false, 'Could not send the code. Please try again.');
    }
}

/* POST {action:'check_email_code', email, email_code} — lets the form
   confirm the emailed code BEFORE it spends an SMS on the phone step. It does
   not use the code up (the final sign-up still needs it), and a wrong guess
   counts against the same SIGNUP_CODE_MAX_TRIES as the final step, so this
   is not a way around that limit. */
if ((is_scalar($data['action'] ?? null) ? (string) $data['action'] : '') === 'check_email_code') {
    $checkEmail = strtolower($clean($data['email'] ?? ''));
    $checkCode  = preg_replace('/\D/', '', $clean($data['email_code'] ?? $data['code'] ?? ''));
    if (!filter_var($checkEmail, FILTER_VALIDATE_EMAIL) || strlen($checkEmail) > 100) {
        respond(422, false, 'A valid email address is required.');
    }
    if (strlen((string) $checkCode) !== 6) {
        respond(422, false, 'Enter the 6-digit code we emailed you.', ['needs_email_code' => true]);
    }
    try {
        $pdo = require __DIR__ . '/connection.php';
        guard_rate_limit($pdo, 'signup-email-check', 20, 900);
        $cv = $pdo->prepare(
            "SELECT id, code_hash, attempts FROM email_verification
             WHERE email = :e AND used_at IS NULL AND expires_at > NOW() ORDER BY id DESC LIMIT 1"
        );
        $cv->execute([':e' => $checkEmail]);
        $row = $cv->fetch(PDO::FETCH_ASSOC);
        if (!$row || !signup_take_try($pdo, (int) $row['id'])) {
            respond(410, false, 'That code has expired. Request a new one and try again.', ['needs_email_code' => true]);
        }
        if (!hash_equals((string) $row['code_hash'], signup_code_hash($checkEmail, (string) $checkCode))) {
            guard_log($pdo, ['email' => $checkEmail], 'signup.email_code_wrong', [
                'category' => 'auth', 'level' => 'warning',
                'summary'  => 'Sign-up email code check: wrong code',
            ]);
            $left = max(0, SIGNUP_CODE_MAX_TRIES - (int) $row['attempts'] - 1);
            respond(422, false, $left > 0
                ? 'That code is not right. Check the email and try again.'
                : 'That code is not right, and no tries are left. Request a new code.', ['needs_email_code' => true, 'tries_left' => $left]);
        }
        signup_give_back($pdo, (int) $row['id']);
        respond(200, true, 'Email confirmed.');
    } catch (Throwable $e) {
        error_log('[spectranox] signup email code check failed: ' . $e->getMessage());
        respond(500, false, 'Could not check the code. Please try again.');
    }
}

/* POST {action:'check_any', email, phone, code}: one typed code, two places it
   may have come from (way "either"). Answers which one it was; the final
   sign-up then carries phone_proof, or the same code as email_code. */
if ((is_scalar($data['action'] ?? null) ? (string) $data['action'] : '') === 'check_any') {
    $anyEmail = strtolower($clean($data['email'] ?? ''));
    $anyPhone = signup_normalise_number($clean($data['phone'] ?? ''));
    $anyCode  = (string) preg_replace('/\D/', '', $clean($data['code'] ?? ''));
    if (!filter_var($anyEmail, FILTER_VALIDATE_EMAIL) || $anyPhone === null || strlen($anyCode) !== 6) {
        respond(422, false, 'Enter the 6-digit code we sent you.');
    }
    try {
        $pdo = require __DIR__ . '/connection.php';
        if (code_way($pdo) !== 'either') {
            respond(409, false, 'The way codes are sent has just changed. Please reload the page.');
        }
        guard_rate_limit($pdo, 'signup-any-check', 20, 900);
        $wa = code_try($pdo, $anyPhone, $anyCode);
        if ($wa['right']) {
            $proof = code_proof($pdo, $wa['id']);
            if ($proof === null) {
                respond(410, false, 'That code was used already. Request a new one and try again.');
            }
            respond(200, true, 'Confirmed.', ['via' => 'whatsapp', 'phone_proof' => $proof]);
        }
        $cv = $pdo->prepare("SELECT id, code_hash, attempts FROM email_verification WHERE email = :e AND used_at IS NULL AND expires_at > NOW() ORDER BY id DESC LIMIT 1");
        $cv->execute([':e' => $anyEmail]);
        $row  = $cv->fetch(PDO::FETCH_ASSOC);
        $mine = $row && signup_take_try($pdo, (int) $row['id']);
        if ($mine && hash_equals((string) $row['code_hash'], signup_code_hash($anyEmail, $anyCode))) {
            signup_give_back($pdo, (int) $row['id']);
            respond(200, true, 'Confirmed.', ['via' => 'email']);
        }
        if (!$mine && !$wa['id']) {
            respond(410, false, 'That code has expired. Request a new one and try again.');
        }
        guard_log($pdo, ['email' => $anyEmail], 'signup.code_wrong', [
            'category' => 'auth', 'level' => 'warning', 'summary' => 'Sign-up: wrong code',
        ]);
        $left = max($wa['left'], $mine ? SIGNUP_CODE_MAX_TRIES - (int) $row['attempts'] - 1 : 0);
        respond(422, false, $left > 0 ? 'That code is not right. Check it and try again.' : 'That code is not right, and no tries are left. Request a new code.');
    } catch (Throwable $e) {
        error_log('[spectranox] signup code check failed: ' . $e->getMessage());
        respond(500, false, 'Could not check the code. Please try again.');
    }
}

$name            = mb_substr($clean($data['fullName'] ?? $data['name'] ?? ''), 0, 100);
$email           = strtolower($clean($data['email'] ?? ''));
$phone           = $clean($data['phone'] ?? $data['phone_number'] ?? '');
$whatsapp        = $clean($data['whatsapp'] ?? '');
$password        = is_scalar($data['password'] ?? null) ? (string) $data['password'] : '';
$confirmPassword = is_scalar($data['confirmPassword'] ?? null) ? (string) $data['confirmPassword'] : '';

if ($name === '') {
    respond(422, false, 'Full name is required.');
}
if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 100) {
    respond(422, false, 'A valid email address is required.');
}
if ($whatsapp === '') {
    $whatsapp = $phone; // same number is the common case; still stored explicitly
}
if ($phone === '') {
    respond(422, false, 'Phone number is required.');
}
$phoneNorm    = signup_normalise_number($phone);
$whatsappNorm = signup_normalise_number($whatsapp);
if ($phoneNorm === null) {
    respond(422, false, 'Enter a valid phone number, including the country code.');
}
if ($whatsappNorm === null) {
    respond(422, false, 'Enter a valid WhatsApp number, including the country code.');
}
if (($weak = guard_password_problem($password, $email)) !== null) {
    respond(422, false, $weak);
}
if ($password !== $confirmPassword) {
    respond(422, false, 'Passwords do not match.');
}

try {
    $pdo = require __DIR__ . '/connection.php';
    guard_rate_limit($pdo, 'signup', 5, 900);

    /* The emailed code first (see send_email_code above): nothing about the
       address is revealed to someone who cannot read its inbox. */
    $way        = code_way($pdo);
    $emailCode  = (string) preg_replace('/\D/', '', $clean($data['email_code'] ?? ''));
    $phoneProof = is_scalar($data['phone_proof'] ?? null) ? trim((string) $data['phone_proof']) : '';
    $askEmail   = $way === 'email' || $way === 'both' || ($way === 'either' && $phoneProof === '');
    $askPhone   = $way === 'whatsapp' || $way === 'both' || ($way === 'either' && !$askEmail);
    $codeRow    = null;
    if ($askEmail) {
    if (strlen($emailCode) !== 6) {
        respond(422, false, 'Enter the 6-digit code we emailed you to finish creating your account.', ['needs_email_code' => true]);
    }
    $cv = $pdo->prepare(
        "SELECT id, code_hash, attempts FROM email_verification
         WHERE email = :e AND used_at IS NULL AND expires_at > NOW() ORDER BY id DESC LIMIT 1"
    );
    $cv->execute([':e' => $email]);
    $codeRow = $cv->fetch(PDO::FETCH_ASSOC);
    if (!$codeRow || !signup_take_try($pdo, (int) $codeRow['id'])) {
        respond(410, false, 'That code has expired. Request a new one and try again.', ['needs_email_code' => true]);
    }
    if (!hash_equals((string) $codeRow['code_hash'], signup_code_hash($email, $emailCode))) {
        guard_log($pdo, ['email' => $email], 'signup.email_code_wrong', [
            'category' => 'auth', 'level' => 'warning',
            'summary'  => 'Sign-up refused: wrong email code',
        ]);
        respond(422, false, 'That code is not right. Check the email and try again.', ['needs_email_code' => true]);
    }
    signup_give_back($pdo, (int) $codeRow['id']);
    }

    /* The number must be one the caller has just proved they can receive an
       SMS on. Checked BEFORE looking the address up: answering "email already
       registered" to anyone who asked turned this endpoint into a free way to
       test which addresses and numbers have accounts. Now that answer needs a
       real SMS verification first. */
    /* Two proofs are accepted: a WhatsApp code confirmed by phone-code.php
       (2026-12-23, 360dialog), or the older Firebase SMS token, which stays
       so an installation without a WhatsApp key keeps working. */
    $idToken    = is_scalar($data['firebase_id_token'] ?? null) ? trim((string) $data['firebase_id_token']) : '';
    $verifiedBy = 'SMS';
    if (!$askPhone) {
        $verifiedBy = '';
    } elseif ($phoneProof !== '') {
        if (!pv_consume_proof($pdo, $phoneProof, $phoneNorm)) {
            guard_log($pdo, ['email' => $email], 'signup.verify_failed', [
                'category' => 'auth', 'level' => 'warning',
                'summary'  => 'Sign-up refused: WhatsApp verification could not be confirmed',
            ]);
            respond(401, false, 'That verification has expired. Request a new code and try again.');
        }
        $verifiedBy = 'WhatsApp';
    } else {
        if ($idToken === '') {
            respond(422, false, 'Verify your phone number to finish creating your account.');
        }
        $verifiedPhone = verify_firebase_phone($idToken);
        if ($verifiedPhone === null) {
            guard_log($pdo, ['email' => $email], 'signup.verify_failed', [
                'category' => 'auth', 'level' => 'warning',
                'summary'  => 'Sign-up refused: phone verification could not be confirmed',
            ]);
            respond(401, false, 'That verification has expired. Request a new code and try again.');
        }
        if (signup_normalise_number($verifiedPhone) !== $phoneNorm) {
            respond(422, false, 'The number you verified is not the number you entered.');
        }
    }

    // Check if user already exists by email OR phone (either spelling of the number)
    $stmt = $pdo->prepare(
        "SELECT id, email, phone FROM users
         WHERE email = :email OR (phone IS NOT NULL AND phone <> '' AND (phone = :phone OR phone = :pnorm))
         LIMIT 1"
    );
    $stmt->execute([':email' => $email, ':phone' => $phone, ':pnorm' => $phoneNorm]);
    $existing = $stmt->fetch(PDO::FETCH_ASSOC);

    if ($existing) {
        $emailMatch = (strtolower($existing['email'] ?? '') === $email);
        $phoneMatch = isset($existing['phone']) && ($existing['phone'] === $phone || $existing['phone'] === $phoneNorm);

        if ($emailMatch && $phoneMatch) {
            respond(409, false, 'Email and Phone number are already registered.');
        } else if ($emailMatch) {
            respond(409, false, 'Email is already registered.');
        } else {
            respond(409, false, 'Phone number is already registered.');
        }
    }

    /* Projects, messages and licences are found by e-mail address. Where nobody
       has proven the address, an account must not open what already waits for it. */
    if (!$askEmail) {
        $st = $pdo->prepare("SELECT (SELECT COUNT(*) FROM portal_projects WHERE user_email = :a) + (SELECT COUNT(*) FROM portal_message WHERE user_email = :b)");
        $st->execute([':a' => $email, ':b' => $email]);
        if ((int) $st->fetchColumn() > 0) {
            guard_log($pdo, ['email' => $email], 'signup.address_in_use', [
                'category' => 'security', 'level' => 'notice',
                'summary'  => 'Sign-up stopped: work already waits for this address and it was not proven',
            ]);
            respond(409, false, 'We already have work for this e-mail address, so please prove it is yours: use "Continue with Google" on the sign-in page, or write to us.');
        }
    }

    // Hash password
    $hashedPassword = password_hash($password, PASSWORD_DEFAULT);

    // Stored normalised, the same way save-contact-details.php stores it.
    $stmtUsers = $pdo->prepare(
        "INSERT INTO users (name, email, phone, whatsapp, password, contact_verified_at, email_verified_at)
         VALUES (:name, :email, :phone, :whatsapp, :password, " . ($askPhone ? 'CURRENT_TIMESTAMP' : 'NULL') . ', ' . ($askEmail ? 'NOW()' : 'NULL') . ')'
    );
    $stmtUsers->execute([
        ':name' => $name,
        ':email' => $email,
        ':phone' => $phoneNorm,
        ':whatsapp' => $whatsappNorm,
        ':password' => $hashedPassword
    ]);
    $newId = (int) $pdo->lastInsertId();
    if ($codeRow) {
        $pdo->prepare("UPDATE email_verification SET used_at = NOW() WHERE id = :id")->execute([':id' => $codeRow['id']]);
    }

    guard_log($pdo, ['id' => $newId, 'email' => $email, 'role' => 'client'], 'signup', [
        'category' => 'auth',
        'target'   => ['user', $newId],
        'summary'  => 'New account created (' . implode(', ', array_filter([$askEmail ? 'email verified by code' : '', $askPhone ? 'phone verified by ' . $verifiedBy : ''])) . ')',
    ]);

    respond(200, true, 'Registration successful!', [
        'user' => [
            'name' => $name,
            'email' => $email,
            'phone' => $phoneNorm
        ]
    ]);

} catch (Throwable $e) {
    if (isset($pdo) && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    error_log('[spectranox] signup failed: ' . $e->getMessage());
    respond(500, false, 'Something went wrong. Please try again.');
}
