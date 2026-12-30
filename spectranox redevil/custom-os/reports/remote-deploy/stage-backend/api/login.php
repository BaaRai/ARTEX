<?php
declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['POST']);

/**
 * Verify a Firebase ID token server-side.
 *
 * The client used to send only an email address alongside google_auth:true,
 * and this endpoint believed it. That meant anyone could POST the address of
 * any account, including a super admin, and be handed a valid session. The
 * token is now checked with Google before any session is issued, and the
 * email is taken from Google's answer rather than from the request.
 */
/* Disabled by an admin in manage-users.php (users.disabled_at). */
function login_is_disabled(PDO $pdo, int $id): bool
{
    try {
        $st = $pdo->prepare("SELECT disabled_at FROM users WHERE id = :id");
        $st->execute([':id' => $id]);
        $v = $st->fetchColumn(); // false = no row, null = not disabled
        return is_string($v) && $v !== '';
    } catch (Throwable $e) {
        return false;
    }
}

function verify_firebase_token(string $idToken): ?array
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
    $data = json_decode($body, true);
    $account = $data['users'][0] ?? null;
    if (!is_array($account) || empty($account['email'])) {
        return null;
    }
    /* An unverified address must not be able to claim an existing account.
       Required to be present AND true (2026-12-11): an answer that simply
       left the field out used to count as verified. */
    if (($account['emailVerified'] ?? false) !== true) {
        return null;
    }
    return [
        'email' => strtolower(trim((string) $account['email'])),
        'name'  => (string) ($account['displayName'] ?? ''),
    ];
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

$email      = mb_substr($clean($data['email'] ?? ''), 0, 190);
$password   = is_scalar($data['password'] ?? null) ? (string) $data['password'] : '';
$isGoogle   = !empty($data['google_auth']);
$googleName = mb_substr($clean($data['name'] ?? 'Google User'), 0, 100);

if ($email === '' && !$isGoogle) {
    respond(422, false, 'Email address is required.');
}

/** The user object every sign-in answers with (shape unchanged). */
function login_payload(array $user, string $sessionId): array
{
    return [
        'name'          => $user['name'],
        'email'         => $user['email'],
        'phone'         => $user['phone'] ?? null,
        'whatsapp'      => $user['whatsapp'] ?? null,
        'needs_contact' => trim((string) ($user['phone'] ?? '')) === '' || trim((string) ($user['whatsapp'] ?? '')) === '',
        'role'          => $user['role'] ?? 'client',
        'privileges'    => guard_privileges($user),
        'profile_pic'   => $user['profile_pic'] ?? null,
        'session_id'    => $sessionId,
    ];
}

try {
    // Connect using connection.php (automatically verifies db connection & table schema)
    $pdo = require __DIR__ . '/connection.php';

    // Handle Google Login / Sign-in
    if ($isGoogle) {
        $idToken = is_scalar($data['id_token'] ?? null) ? (string) $data['id_token'] : '';
        guard_rate_limit($pdo, 'google-login', 20, 300);
        if ($idToken === '' || strlen($idToken) > 8192) {
            guard_log($pdo, $email !== '' ? ['email' => $email] : null, 'login.google_failed', [
                'category' => 'auth', 'level' => 'warning',
                'summary'  => 'Google sign-in refused: no token',
            ]);
            respond(401, false, 'Google sign-in could not be verified. Please try again.');
        }

        $verified = verify_firebase_token($idToken);
        if ($verified === null) {
            guard_log($pdo, $email !== '' ? ['email' => $email] : null, 'login.google_failed', [
                'category' => 'auth', 'level' => 'warning',
                'summary'  => 'Google sign-in refused: token could not be verified',
            ]);
            respond(401, false, 'Google sign-in could not be verified. Please try again.');
        }

        // Identity comes from Google, never from the request body.
        $email      = $verified['email'];
        $googleName = $verified['name'] !== '' ? mb_substr($verified['name'], 0, 100) : $googleName;

        $stmt = $pdo->prepare("SELECT id, name, email, phone, whatsapp, role, privileges, profile_pic, email_verified_at FROM users WHERE email = :email");
        $stmt->execute([':email' => $email]);
        $user = $stmt->fetch(PDO::FETCH_ASSOC);

        $created = false;
        $reclaimed = false;
        if (!$user) {
            // Auto-register Google user if not present. Google has just proved the address.
            $dummyPass = password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT);
            $stmtInsert = $pdo->prepare("INSERT INTO users (name, email, password, role, email_verified_at) VALUES (:name, :email, :password, 'client', NOW())");
            $stmtInsert->execute([
                ':name' => $googleName !== '' ? $googleName : 'Google User',
                ':email' => $email,
                ':password' => $dummyPass
            ]);
            $user = [
                'id' => (int) $pdo->lastInsertId(), 'name' => $googleName !== '' ? $googleName : 'Google User',
                'email' => $email, 'phone' => null, 'whatsapp' => null, 'role' => 'client', 'profile_pic' => null,
            ];
            $created = true;
        }

        if (!$created && login_is_disabled($pdo, (int) $user['id'])) {
            guard_log($pdo, $user, 'login.disabled', [
                'category' => 'security', 'level' => 'warning', 'target' => ['user', $user['id']],
                'summary'  => 'Google sign-in refused: the account is disabled',
            ]);
            respond(403, false, 'This account has been disabled. Please contact Spectranox.');
        }

        /* The address has just been proven by Google. If this account had
           never proven it (signed up with a password before email codes
           existed), whoever made it may not own the address: they could have
           registered someone else's email and waited. The real owner is now
           here, so the password nobody proved is replaced with a random one,
           every other session and reset link ends, and it is logged. */
        if (!$created && empty($user['email_verified_at'])) {
            $pdo->prepare("UPDATE users SET password = :p, email_verified_at = NOW() WHERE id = :id")
                ->execute([':p' => password_hash(bin2hex(random_bytes(24)), PASSWORD_DEFAULT), ':id' => $user['id']]);
            guard_session_end($pdo, (int) $user['id']);
            try {
                $pdo->prepare("UPDATE password_reset SET used_at = CURRENT_TIMESTAMP WHERE user_id = :u AND used_at IS NULL")
                    ->execute([':u' => $user['id']]);
            } catch (Throwable $e) {}
            guard_log($pdo, $user, 'account.email_reclaimed', [
                'category' => 'security', 'level' => 'critical', 'target' => ['user', $user['id']],
                'summary'  => 'First Google sign-in on an account whose email was never verified: password reset to random, all other sessions signed out',
            ]);
            $reclaimed = true;
        }
        unset($user['email_verified_at']);

        $sessionId = guard_session_start($pdo, (int) $user['id']);
        if ($created) {
            guard_log($pdo, $user, 'signup.google', [
                'category' => 'auth', 'target' => ['user', $user['id']],
                'summary'  => 'New account created through Google sign-in',
            ]);
        }
        guard_log($pdo, $user, 'login.google', [
            'category' => 'auth', 'target' => ['user', $user['id']],
            'summary'  => 'Signed in with Google',
        ]);

        respond(200, true, 'Google Login successful!', ['user' => login_payload($user, $sessionId)]
            + ($reclaimed ? ['password_reset' => true, 'notice' => 'For your security the old password on this account was removed. Use "Forgot password" if you want to sign in with a password as well.'] : []));
    }

    // Regular Password Login
    if ($password === '') {
        respond(422, false, 'Password is required.');
    }

    // Ten attempts per IP per five minutes: enough for a forgetful user,
    // useless for credential stuffing.
    guard_rate_limit($pdo, 'login', 10, 300);

    /* Ten failures per account per fifteen minutes from any number of
       addresses slows the account down: every further attempt waits 1-2 s
       before the password is checked, so a botnet spreading a guessing run
       across IPs gets a fraction of the speed. It no longer refuses: a hard
       lock let anyone lock any user out by typing wrong passwords for them
       (2026-12-11 security review). The correct password still works. */
    $acctBucket = 'login-acct|' . hash('sha256', strtolower($email));
    $throttled = guard_rate_exceeded($pdo, $acctBucket, 10, 900);
    if ($throttled) {
        guard_log($pdo, ['email' => $email], 'login.throttled', [
            'category' => 'security', 'level' => 'warning',
            'summary'  => 'Sign-in slowed: more than 10 failed attempts on this account in 15 minutes',
        ]);
        usleep(random_int(1000000, 2000000));
    }

    $stmt = $pdo->prepare("SELECT id, name, email, password, phone, whatsapp, role, privileges, profile_pic FROM users WHERE email = :email");
    $stmt->execute([':email' => $email]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    /* Verify against a dummy hash when there is no such user, so the response
       time does not reveal which addresses have accounts. */
    $hash = $user ? (string) $user['password'] : password_hash(bin2hex(random_bytes(8)), PASSWORD_DEFAULT);
    $ok   = password_verify($password, $hash) && $user;

    if (!$ok) {
        guard_rate_record($pdo, $acctBucket);
        guard_log($pdo, $user ? ['id' => $user['id'], 'email' => $user['email'], 'role' => $user['role']] : ['email' => $email],
            'login.failed', [
                'category' => 'auth', 'level' => 'warning',
                'target'   => $user ? ['user', $user['id']] : [null, null],
                'summary'  => 'Failed sign-in for ' . $email . ($user ? '' : ' (no such account)'),
                'meta'     => ['attempted_email' => $email],
            ]);
        respond(401, false, 'Invalid email or password.');
    }

    if (login_is_disabled($pdo, (int) $user['id'])) {
        guard_log($pdo, $user, 'login.disabled', [
            'category' => 'security', 'level' => 'warning', 'target' => ['user', $user['id']],
            'summary'  => 'Sign-in refused: the account is disabled',
        ]);
        respond(403, false, 'This account has been disabled. Please contact Spectranox.');
    }

    // Keep hashes current when PHP's default algorithm or cost moves on.
    if (password_needs_rehash($user['password'], PASSWORD_DEFAULT)) {
        $pdo->prepare("UPDATE users SET password = :p WHERE id = :id")
            ->execute([':p' => password_hash($password, PASSWORD_DEFAULT), ':id' => $user['id']]);
    }

    $sessionId = guard_session_start($pdo, (int) $user['id']);
    guard_log($pdo, $user, 'login.success', [
        'category' => 'auth', 'target' => ['user', $user['id']],
        'summary'  => 'Signed in with email and password',
    ]);

    respond(200, true, 'Login successful!', ['user' => login_payload($user, $sessionId)]);

} catch (Throwable $e) {
    error_log('[spectranox] login failed: ' . $e->getMessage());
    respond(500, false, 'Something went wrong. Please try again.');
}
