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

// Input parsing
$in         = guard_body();
$projectId  = (int) ($in['project_id'] ?? 0);
$actionType = guard_str($in['action_type'] ?? '', 20); // 'payment' or 'agreement'

/* Which stage each upload belongs to. Before, a client could post a payment
   screenshot against a project in any state, including one already live or
   delivered, and drag it back to "payment submitted". */
/* 2026-12-11 security review: a payment only once a quote has been
   accepted ('accepted'), or to replace the proof already sent. 'quoted' (a
   quote the client has not accepted yet) is no longer enough. */
const SUBMIT_ALLOWED_FROM = [
    'payment'   => ['accepted', 'payment_submitted'],
    'agreement' => ['payment_verified', 'agreement_submitted'],
];
const SUBMIT_FILE_MAX = 10 * 1024 * 1024;

try {
    $pdo = require __DIR__ . '/connection.php';
    require_once __DIR__ . '/_lifecycle.php';

    // Verify session (X-Session-Id header, or session_id in the form / query)
    $user = guard_user($pdo);
    if ($user === null && guard_session_token() !== '') {
        respond(401, false, 'Invalid or expired session.');
    }
    if ($user === null || $projectId <= 0 || !isset(SUBMIT_ALLOWED_FROM[$actionType])) {
        respond(400, false, 'Session ID, Project ID, and Action Type (payment/agreement) are required.');
    }
    guard_rate_limit($pdo, 'submit-payment', 10, 600);

    $email = $user['email'];

    // Verify project ownership
    $projectStmt = $pdo->prepare("SELECT * FROM portal_projects WHERE id = :id AND user_email = :email");
    $projectStmt->execute([':id' => $projectId, ':email' => $email]);
    $project = $projectStmt->fetch();

    if (!$project) {
        guard_log($pdo, $user, 'project.access_denied', [
            'category' => 'security', 'level' => 'warning', 'target' => ['project', $projectId],
            'summary'  => 'Tried to upload a ' . $actionType . ' file to a project that is not theirs',
        ]);
        respond(404, false, 'Project not found or unauthorized access.');
    }
    /* The older estimate flow: the team sets an estimate (quote_range) and no
       formal quote; the client confirms it by paying at 'quoted'. Allowed only
       when there is an estimate and no formal quote was sent or accepted. */
    $estimateOnly = false;
    if ($actionType === 'payment' && (string) $project['status'] === 'quoted'
        && trim((string) ($project['quote_range'] ?? '')) !== '') {
        $fq = $pdo->prepare("SELECT COUNT(*) FROM project_quote WHERE project_id = :p AND status IN ('sent','accepted')");
        $fq->execute([':p' => $projectId]);
        $estimateOnly = (int) $fq->fetchColumn() === 0;
    }
    if (!$estimateOnly && !in_array((string) $project['status'], SUBMIT_ALLOWED_FROM[$actionType], true)) {
        respond(409, false, $actionType === 'payment'
            ? 'This project is not waiting for a payment right now.'
            : 'This project is not waiting for a signed agreement right now.');
    }
    /* The status alone is decisive (only accept_quote or the team can move a
       project to 'accepted'); when the project names an accepted quote, that
       quote must really be accepted, not superseded or declined since. */
    if ($actionType === 'payment' && (int) ($project['accepted_quote_id'] ?? 0) > 0) {
        $acc = $pdo->prepare("SELECT status FROM project_quote WHERE id = :q AND project_id = :p");
        $acc->execute([':q' => (int) ($project['accepted_quote_id'] ?? 0), ':p' => $projectId]);
        if ($acc->fetchColumn() !== 'accepted') {
            guard_log($pdo, $user, 'payment.refused', [
                'category' => 'client', 'level' => 'notice', 'target' => ['project', $projectId],
                'summary'  => 'Payment upload refused: no accepted quote on project #' . $projectId,
            ]);
            respond(409, false, 'Accept the quote before sending a payment.');
        }
    }

    // Process file upload
    $uploadedPath = null;
    $fileKey = $actionType === 'payment' ? 'screenshot' : 'agreement';

    if (isset($_FILES[$fileKey]) && ($_FILES[$fileKey]['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
        // A screenshot or a signed document: pictures, PDF, Word. Never scripts,
        // HTML or SVG (see guard_upload_name in _guard.php).
        $allowedExt = array_merge(GUARD_UPLOAD_IMAGES, ['pdf', 'doc', 'docx']);
        $problem = guard_upload_check($_FILES[$fileKey], $allowedExt, SUBMIT_FILE_MAX);
        if ($problem !== null) {
            respond(str_contains($problem, 'too large') ? 413 : 415, false, $problem);
        }
        // Private folder, random name, read through file.php (2026-12-11).
        $privateRel = guard_private_dir($pdo);
        $uploadDir = __DIR__ . '/' . $privateRel . '/';
        $fileName = guard_private_name((string) $_FILES[$fileKey]['name'], $allowedExt);
        if ($fileName !== null && move_uploaded_file($_FILES[$fileKey]['tmp_name'], $uploadDir . $fileName)) {
            $uploadedPath = 'api/' . $privateRel . '/' . $fileName;
        }
    }

    if (!$uploadedPath) {
        respond(400, false, 'File upload failed. Please attach a valid screenshot or document.');
    }

    $actor = ['email' => $user['email'], 'name' => $user['name'], 'role' => $user['role']];
    if ($actionType === 'payment') {
        $pdo->prepare("UPDATE portal_projects SET payment_screenshot = :path WHERE id = :id")
            ->execute([':path' => $uploadedPath, ':id' => $projectId]);
        lc_set_status($pdo, $projectId, 'payment_submitted', $actor);
        guard_log($pdo, $user, 'payment.submit', [
            'category' => 'client', 'target' => ['project', $projectId],
            'summary'  => 'Payment screenshot uploaded for project #' . $projectId . ' (' . $project['project_name'] . ')',
        ]);
        respond(200, true, 'Payment screenshot submitted successfully!');
    } else {
        $pdo->prepare("UPDATE portal_projects SET signed_agreement = :path WHERE id = :id")
            ->execute([':path' => $uploadedPath, ':id' => $projectId]);
        lc_set_status($pdo, $projectId, 'agreement_submitted', $actor);
        guard_log($pdo, $user, 'agreement.submit', [
            'category' => 'client', 'target' => ['project', $projectId],
            'summary'  => 'Signed agreement uploaded for project #' . $projectId . ' (' . $project['project_name'] . ')',
        ]);
        respond(200, true, 'Signed agreement submitted successfully!');
    }

} catch (Throwable $e) {
    error_log('[spectranox] submit-payment failed: ' . $e->getMessage());
    respond(500, false, 'Something went wrong. Please try again.');
}
