<?php
declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_two_step.php';
require_once __DIR__ . '/_codes.php';
require_once __DIR__ . '/_os_link.php';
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

$ticket     = is_scalar($data['ticket'] ?? null) ? (string) $data['ticket'] : '';
if ($email === '' && !$isGoogle && $ticket === '' && ($data['confirm'] ?? false) !== true) {
    respond(422, false, 'Email address is required.');
}

/** Password or Google was right; the code from the phone is still missing. */
/**
 * "Confirm it's you" (2026-12-27): somebody already signed in proves it again
 * before a key is shown. The same checks as a sign-in, for that account only,
 * so it can never become a way into another one. Null for a normal sign-in.
 */
function login_confirming(PDO $pdo, array $data): ?array
{
    if (($data['confirm'] ?? false) !== true) {
        return null;
    }
    $who = guard_user($pdo, true);
    if ($who === null) {
        respond(401, false, 'Your session ended, please sign in again.', ['code' => 'session_ended']);
    }
    return $who;
}

function login_not_the_same(PDO $pdo, array $who): never
{
    guard_log($pdo, $who, 'login.confirm_other', ['category' => 'security', 'level' => 'warning', 'target' => ['user', $who['id']],
        'summary' => 'Confirming a sign-in refused: another account was used']);
    respond(403, false, 'Please use the account you are signed in with: ' . $who['email'] . '.');
    exit;
}

function login_ask_code(PDO $pdo, int $userId): void
{
    respond(200, false, 'Enter the code from your authenticator app.', ['two_step' => true, 'ticket' => ts_ticket($pdo, $userId)]);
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
    $confirming = login_confirming($pdo, $data);
    if ($confirming !== null && !$isGoogle) {
        $email = (string) $confirming['email']; // never one named by the request
    }

    /* The second step: the code from the phone, for somebody whose password or
       Google account was right a moment ago. */
    if ($ticket !== '') {
        guard_rate_limit($pdo, 'login-code', 15, 300);
        $uid = ts_ticket_user($pdo, $ticket);
        if ($uid === null) {
            respond(401, false, 'That took too long. Please sign in again.', ['restart' => true]);
        }
        $st = $pdo->prepare("SELECT id, name, email, phone, whatsapp, role, privileges, profile_pic FROM users WHERE id = :i AND disabled_at IS NULL");
        $st->execute([':i' => $uid]);
        $user = $st->fetch(PDO::FETCH_ASSOC);
        if ($confirming !== null && (int) $confirming['id'] !== (int) $uid) {
            login_not_the_same($pdo, $confirming);
        }
        $bucket = 'login-code|' . $uid;
        if (!$user || guard_rate_exceeded($pdo, $bucket, 6, 900)) {
            respond(429, false, 'Too many wrong codes. Please wait 15 minutes and sign in again.', ['restart' => true]);
        }
        guard_rate_record($pdo, $bucket); // before the check, so a burst cannot share a try
        $how = ts_check($pdo, $uid, is_scalar($data['code'] ?? null) ? (string) $data['code'] : '');
        if ($how === null) {
            guard_log($pdo, $user, 'two_step.wrong', ['category' => 'security', 'level' => 'warning', 'target' => ['user', $uid],
                'summary' => 'Right password, wrong two-step code']);
            respond(422, false, 'That code is not right. Open your authenticator app and use the newest code.');
        }
        $pdo->prepare('DELETE FROM rate_limit WHERE bucket = :b')->execute([':b' => $bucket]);
        $sessionId = guard_session_start($pdo, $uid);
        guard_log($pdo, $user, 'login.success', ['category' => 'auth', 'level' => $how === 'backup' ? 'notice' : 'info', 'target' => ['user', $uid],
            'summary' => ($confirming !== null ? 'Confirmed it is them with two steps' : 'Signed in with two steps') . ($how === 'backup' ? ' (used a spare code)' : '')]);
        respond(200, true, 'Login successful!', ['user' => login_payload($user, $sessionId)]);
    }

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

        // Identity comes from Google, never from the request body. The database
        // treats "é" as "e", so an address with such letters could meet another
        // person's account: plain addresses only.
        $email      = $verified['email'];
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            respond(401, false, 'This Google address cannot be used here. Please use another one.');
        }
        // Before an account could be made or changed below.
        if ($confirming !== null && strcasecmp($email, (string) $confirming['email']) !== 0) {
            login_not_the_same($pdo, $confirming);
        }
        $googleName = $verified['name'] !== '' ? mb_substr($verified['name'], 0, 100) : $googleName;

        $stmt = $pdo->prepare("SELECT id, name, email, phone, whatsapp, role, privileges, profile_pic, email_verified_at, two_step_at FROM users WHERE email = :email");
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
            osl_end_user($pdo, (int) $user['id'], 'password');
            if (code_drop_number($pdo, (int) $user['id'])) {
                $user['phone'] = $user['whatsapp'] = null;
            }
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
        if (!empty($user['two_step_at'])) {
            login_ask_code($pdo, (int) $user['id']);
        }

        $sessionId = guard_session_start($pdo, (int) $user['id']);
        if ($created) {
            guard_log($pdo, $user, 'signup.google', [
                'category' => 'auth', 'target' => ['user', $user['id']],
                'summary'  => 'New account created through Google sign-in',
            ]);
        }
        guard_log($pdo, $user, 'login.google', [
            'category' => 'auth', 'target' => ['user', $user['id']],
            'summary'  => $confirming !== null ? 'Confirmed it is them with Google' : 'Signed in with Google',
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

    $stmt = $pdo->prepare("SELECT id, name, email, password, phone, whatsapp, role, privileges, profile_pic, two_step_at, password_temp_until,
        password_temp_until < NOW() AS temp_over FROM users WHERE email = :email");
    $stmt->execute([':email' => $email]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    /* Verify against a dummy hash when there is no such user, so the response
       time does not reveal which addresses have accounts. */
    if ($user && strcasecmp((string) $user['email'], $email) !== 0) {
        $user = false; // the database takes "é" for "e"; an address must match exactly
    }
    $hash = $user ? (string) $user['password'] : sprintf('$2y$%02d$', PASSWORD_BCRYPT_DEFAULT_COST) . 'N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy';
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

    /* A password somebody else saw (manage-users.php): it opens nothing, it only
       leads to choosing one's own. */
    if (!empty($user['password_temp_until'])) {
        if ($user['temp_over']) {
            respond(403, false, 'This first password has ended. Use "Forgot password" to choose your own.');
        }
        $pdo->prepare("UPDATE password_reset SET used_at = CURRENT_TIMESTAMP WHERE user_id = :u AND used_at IS NULL")->execute([':u' => $user['id']]);
        $once = bin2hex(random_bytes(32));
        // "wa|": a link that does not count as proof of the e-mail address.
        $pdo->prepare("INSERT INTO password_reset (user_id, token_hash, expires_at, requested_ip) VALUES (:u, :h, DATE_ADD(NOW(), INTERVAL 15 MINUTE), :ip)")
            ->execute([':u' => $user['id'], ':h' => hash('sha256', 'wa|' . $once), ':ip' => guard_client_ip()]);
        guard_log($pdo, $user, 'login.first_password', ['category' => 'auth', 'target' => ['user', $user['id']], 'summary' => 'First sign-in: asked to choose their own password']);
        respond(200, false, 'Choose your own password to continue.', ['choose_password' => $once]);
    }

    // Keep hashes current when PHP's default algorithm or cost moves on.
    if (password_needs_rehash($user['password'], PASSWORD_DEFAULT)) {
        $old = osl_password_mark($user);
        $user['password'] = password_hash($password, PASSWORD_DEFAULT);
        $pdo->prepare("UPDATE users SET password = :p WHERE id = :id")
            ->execute([':p' => $user['password'], ':id' => $user['id']]);
        // The same password, stored better: connected laptops stay connected.
        $pdo->prepare('UPDATE os_link SET password_mark = :n WHERE user_id = :u AND password_mark = :o')
            ->execute([':n' => osl_password_mark($user), ':u' => $user['id'], ':o' => $old]);
    }

    if (!empty($user['two_step_at'])) {
        login_ask_code($pdo, (int) $user['id']);
    }

    $sessionId = guard_session_start($pdo, (int) $user['id']);
    guard_log($pdo, $user, 'login.success', [
        'category' => 'auth', 'target' => ['user', $user['id']],
        'summary'  => $confirming !== null ? 'Confirmed it is them with their password' : 'Signed in with email and password',
    ]);

    respond(200, true, 'Login successful!', ['user' => login_payload($user, $sessionId)]);

} catch (Throwable $e) {
    error_log('[spectranox] login failed: ' . $e->getMessage());
    respond(500, false, 'Something went wrong. Please try again.');
}
