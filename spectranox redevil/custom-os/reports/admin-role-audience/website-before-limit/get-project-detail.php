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

$id = (int)($_GET['id'] ?? 0);

try {
    $pdo = require __DIR__ . '/connection.php';

    // X-Session-Id header or ?session_id=; expired sessions are refused.
    $user = guard_user($pdo);
    if ($user === null && guard_session_token() !== '') {
        respond(401, false, 'Invalid or expired session.');
    }
    if ($user === null || $id <= 0) {
        respond(400, false, 'Session ID and Project ID are required.');
    }

    $email = $user['email'];

    // Retrieve specific project details
    $projectStmt = $pdo->prepare("SELECT * FROM portal_projects WHERE id = :id AND user_email = :email");
    $projectStmt->execute([':id' => $id, ':email' => $email]);
    $project = $projectStmt->fetch(PDO::FETCH_ASSOC);

    if (!$project) {
        respond(404, false, 'Project not found.');
    }

    $project = guard_project_file_urls($pdo, $user, $project); // signed file.php links (2026-12-11)
    respond(200, true, 'Project loaded successfully.', ['project' => $project]);

} catch (Throwable $e) {
    error_log('[spectranox] get-project-detail.php failed: ' . $e->getMessage());
    respond(500, false, 'Something went wrong. Please try again.');
}
