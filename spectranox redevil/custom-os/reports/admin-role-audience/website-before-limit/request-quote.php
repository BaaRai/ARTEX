<?php
declare(strict_types=1);

// ----- Load config -----
// ----- Headers / CORS -----
require_once __DIR__ . '/_guard.php';
guard_cors(['POST']);

function respond(int $code, bool $success, string $message, array $data = []): void
{
    http_response_code($code);
    echo json_encode(array_merge(['success' => $success, 'message' => $message], $data));
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    respond(405, false, 'Method not allowed.');
}

const QUOTE_FILE_MAX = 15 * 1024 * 1024; // per file
const QUOTE_MAX_FILES = 5;

try {
    $pdo = require __DIR__ . '/connection.php';
    require_once __DIR__ . '/_lifecycle.php';

    // X-Session-Id header, or session_id in the form / query.
    $user = guard_user($pdo);
    if ($user === null) {
        if (guard_session_token() === '') {
            respond(400, false, 'Session ID is required.');
        }
        respond(401, false, 'Invalid or expired session.');
    }
    guard_rate_limit($pdo, 'request-quote', 10, 600);
    $open = $pdo->prepare("SELECT COUNT(*) FROM portal_projects WHERE user_email = :e AND created_at > NOW() - INTERVAL 1 DAY");
    $open->execute([':e' => $user['email']]);
    if ((int) $open->fetchColumn() >= 20) {
        respond(429, false, 'You have sent many requests today. Please write to us instead, we will gladly help.');
    }

    $email = $user['email'];

    // Retrieve input values (form-data or JSON)
    $in = guard_body();
    $serviceName = guard_str($in['service_name'] ?? '', 100);
    $projectName = guard_str($in['project_name'] ?? '', 100);
    $description = guard_str($in['description'] ?? '', 8000);

    if ($serviceName === '' || $projectName === '' || $description === '') {
        respond(422, false, 'Please fill in all required fields.');
    }

    // Handle File / Image upload (supporting single 'file' or multiple 'files')
    $filePaths = [];
    /* Brief attachments are client documents: private folder, random name,
       read through file.php (2026-12-11). */
    $privateRel = guard_private_dir($pdo);
    $uploadDir = __DIR__ . '/' . $privateRel . '/';

    // Briefs and images: documents plus pictures. Never scripts, HTML or SVG
    // (see guard_upload_name in _guard.php).
    $allowedExt = array_merge(GUARD_UPLOAD_DOCUMENTS, GUARD_UPLOAD_IMAGES);

    // Collect the files first, so a refused file stops the request before
    // anything is stored.
    $incoming = [];
    // 1. Multiple file attachments (cap at 5)
    if (isset($_FILES['files']) && is_array($_FILES['files']['name'])) {
        $count = count($_FILES['files']['name']);
        if ($count > QUOTE_MAX_FILES) {
            respond(422, false, 'Please attach at most ' . QUOTE_MAX_FILES . ' files.');
        }
        for ($i = 0; $i < $count; $i++) {
            if (($_FILES['files']['error'][$i] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_NO_FILE) {
                continue;
            }
            $incoming[] = [
                'name' => (string) $_FILES['files']['name'][$i],
                'tmp_name' => $_FILES['files']['tmp_name'][$i],
                'error' => $_FILES['files']['error'][$i],
                'size' => $_FILES['files']['size'][$i],
            ];
        }
    }
    // 2. Fallback single file upload
    elseif (isset($_FILES['file']) && ($_FILES['file']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
        $incoming[] = $_FILES['file'];
    }

    $planned = [];
    foreach ($incoming as $f) {
        $problem = guard_upload_check($f, $allowedExt, QUOTE_FILE_MAX);
        if ($problem !== null) {
            respond(str_contains($problem, 'too large') ? 413 : 415, false, $problem);
        }
        $planned[] = [$f['tmp_name'], guard_private_name((string) $f['name'], $allowedExt)];
    }
    foreach ($planned as [$tmpName, $fileName]) {
        if ($fileName !== null && move_uploaded_file($tmpName, $uploadDir . $fileName)) {
            $filePaths[] = 'api/' . $privateRel . '/' . $fileName;
        }
    }

    $filePathValue = !empty($filePaths) ? json_encode($filePaths) : null;

    // Insert request
    $insertStmt = $pdo->prepare("INSERT INTO portal_projects (user_email, service_name, project_name, description, file_path, status)
                                 VALUES (:email, :service_name, :project_name, :description, :file_path, 'pending')");
    $insertStmt->execute([
        ':email' => $email,
        ':service_name' => $serviceName,
        ':project_name' => $projectName,
        ':description' => $description,
        ':file_path' => $filePathValue
    ]);
    $projectId = (int) $pdo->lastInsertId();

    /* First line of the project history, visible to the client and the
       team, so the timeline is never empty after a request. */
    lc_log(
        $pdo,
        $projectId,
        ['email' => $user['email'], 'name' => $user['name'] ?? null, 'role' => $user['role'] ?? null],
        'quote_requested',
        'Quote requested: ' . $projectName . ' (' . $serviceName . ')'
            . (count($filePaths) ? ' · ' . count($filePaths) . ' file' . (count($filePaths) === 1 ? '' : 's') . ' attached' : ''),
        ['files' => count($filePaths)]
    );

    guard_log($pdo, $user, 'project.request', [
        'category' => 'client',
        'target'   => ['project', $projectId],
        'summary'  => 'Quote requested: ' . $projectName . ' (' . $serviceName . ')',
        'meta'     => ['files' => count($filePaths)],
    ]);

    respond(200, true, 'Quote request submitted successfully!', ['project_id' => $projectId]);

} catch (Throwable $e) {
    error_log('[spectranox] request-quote failed: ' . $e->getMessage());
    respond(500, false, 'Something went wrong. Please try again.');
}
