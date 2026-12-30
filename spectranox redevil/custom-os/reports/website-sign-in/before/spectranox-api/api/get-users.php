<?php
declare(strict_types=1);

// ----- Headers / CORS -----
require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_codes.php';
guard_cors(['GET', 'POST']);

function respond(int $code, bool $success, string $message, array $data = []): void
{
    http_response_code($code);
    echo json_encode(array_merge(['success' => $success, 'message' => $message], $data));
    exit;
}

/* The caller's own account, resolved from the session (X-Session-Id header,
   or session_id in the query or body). Expired sessions are refused here
   like everywhere else. */
try {
    $pdo = require __DIR__ . '/connection.php';

    $session = guard_user($pdo);
    if ($session === null) {
        if (guard_session_token() === '') {
            respond(400, false, 'Session ID is required.');
        }
        respond(401, false, 'Invalid or expired session.');
    }

    $stmt = $pdo->prepare("SELECT id, name, email, phone, whatsapp, role, privileges, company, profile_pic, contact_verified_at FROM users WHERE id = :id");
    $stmt->execute([':id' => $session['id']]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$user) {
        respond(401, false, 'Invalid or expired session.');
    }
    $user['role'] = $session['role'];
    $user['privileges'] = $session['privileges'];

    respond(200, true, 'User details retrieved successfully.', [
        'user' => [
            'id' => $user['id'],
            'name' => $user['name'],
            'email' => $user['email'],
            'phone' => $user['phone'] ?? null,
            'whatsapp' => $user['whatsapp'] ?? null,
            'role' => $user['role'] ?? 'client',
            'privileges' => guard_privileges($user),
            /* The team must use two-step sign-in and this member does not yet. */
            'two_step_needed' => !empty($session['two_step_needed']),
            'company' => $user['company'] ?? null,
            'profile_pic' => $user['profile_pic'] ?? null,
            /* Whether that number was ever proved by SMS. A number that was
               only typed is not a number anyone can be reached on, which is
               the whole point of collecting it. */
            'contact_verified_at' => $user['contact_verified_at'] ?? null,
            // false: codes go by e-mail only, so an unproven number is enough to come in.
            'phone_code' => code_by_whatsapp($pdo)
        ]
    ]);

} catch (Throwable $e) {
    error_log('[spectranox] get-users failed: ' . $e->getMessage());
    respond(500, false, 'Something went wrong. Please try again.');
}
