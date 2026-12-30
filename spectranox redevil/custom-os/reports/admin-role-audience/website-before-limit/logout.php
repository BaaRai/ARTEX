<?php
/**
 * Spectranox — sign out.
 *
 * The session to end is the one presented (X-Session-Id header, or
 * session_id in the body or query), never an email address. Signing out by
 * email let anyone sign anyone else out, including a super admin mid-task,
 * simply by knowing the address.
 *
 * A request that names only an email still gets the same success answer, so
 * an older page that has not been updated does not show an error, but nothing
 * is changed for it.
 */
declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['POST']);

function respond(int $code, bool $success, string $message): void
{
    http_response_code($code);
    echo json_encode(['success' => $success, 'message' => $message]);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    respond(405, false, 'Method not allowed.');
}

try {
    $pdo  = require __DIR__ . '/connection.php';
    guard_allow_laptop();
    $user = guard_user($pdo);

    if (isset($user['laptop'])) {
        // Only this laptop session: the person's other devices stay signed in.
        osl_end_session($pdo, $user['laptop']['id']);
        guard_log($pdo, $user, 'logout', [
            'category' => 'auth',
            'target'   => ['user', $user['id']],
            'summary'  => 'Signed out of a session opened from a connected laptop',
        ]);
    } elseif ($user !== null) {
        guard_session_end($pdo, (int) $user['id']);
        guard_log($pdo, $user, 'logout', [
            'category' => 'auth',
            'target'   => ['user', $user['id']],
            'summary'  => 'Signed out',
        ]);
    }

    respond(200, true, 'Logout successful. Session erased.');
} catch (Throwable $e) {
    error_log('[spectranox] logout failed: ' . $e->getMessage());
    respond(500, false, 'Something went wrong. Please try again.');
}
