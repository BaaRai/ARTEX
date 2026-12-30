<?php
declare(strict_types=1);

// ----- Load config -----
// ----- Headers / CORS -----
require_once __DIR__ . '/_guard.php';
guard_cors(['GET']);

function respond(int $code, bool $success, string $message, array $data = []): void
{
    http_response_code($code);
    echo json_encode(array_merge(['success' => $success, 'message' => $message], $data));
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    respond(405, false, 'Method not allowed.');
}

try {
    $pdo = require __DIR__ . '/connection.php';

    // X-Session-Id header or ?session_id=; expired sessions are refused.
    $user = guard_user($pdo);
    if ($user === null) {
        if (guard_session_token() === '') {
            respond(400, false, 'Session ID is required.');
        }
        respond(401, false, 'Invalid or expired session.');
    }

    $email = $user['email'];

    // Retrieve user's project consultations
    $projectStmt = $pdo->prepare("SELECT * FROM portal_projects WHERE user_email = :email ORDER BY created_at DESC");
    $projectStmt->execute([':email' => $email]);
    $projects = $projectStmt->fetchAll(PDO::FETCH_ASSOC);
    // Signed file.php links next to the stored paths (2026-12-11).
    foreach ($projects as &$p) {
        $p = guard_project_file_urls($pdo, $user, $p);
    }
    unset($p);

    respond(200, true, 'Projects loaded successfully.', ['projects' => $projects]);

} catch (Throwable $e) {
    error_log('[spectranox] get-projects.php failed: ' . $e->getMessage());
    respond(500, false, 'Something went wrong. Please try again.');
}
