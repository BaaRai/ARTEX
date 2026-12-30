<?php
/**
 * Spectranox — private file download (2026-12-11 security review).
 *
 * Client documents (payment proofs, agreements, brief attachments, project
 * files) and CVs used to be plain files under api/uploads that anyone with
 * the URL could open, some under guessable names. They now live in a private
 * folder with random names and are handed out only here, only to:
 *   - the client who owns the project, or staff (admin, super_admin);
 *   - staff alone for CVs.
 *
 * GET file.php?kind=K&id=N[&i=I]
 *   kind=project_file      id = project_file.id
 *   kind=payment           id = project id  (payment_screenshot)
 *   kind=agreement         id = project id  (signed_agreement, from the client)
 *   kind=admin_agreement   id = project id  (admin_agreement_file, from the team)
 *   kind=quote_attachment  id = project id, i = index in file_path (0-based)
 *   kind=resume            id = job_application.id  (staff only)
 *   kind=licence_proof     id = licence_order.id  (its buyer, or "licences")
 *   kind=licence_qr        id = 1  (anybody signed in: the QR code licence buyers pay to)
 * The aliases project=N and application=N are accepted for id.
 *
 * Who is asking: the X-Session-Id header (or session_id), or a signed link
 * &u=<user id>&e=<expiry unix time>&t=<signature> issued in the JSON that
 * lists the file (the *_url / url fields), so <img src> and <a href> work
 * without a header. A signed link is still checked against the user's
 * current rights when it is used.
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';

// CORS for fetch() with the session header from the dev servers / same site.
$origin = (string) ($_SERVER['HTTP_ORIGIN'] ?? '');
if ($origin !== '' && in_array($origin, guard_allowed_origins(), true)) {
    header('Access-Control-Allow-Origin: ' . $origin);
    header('Access-Control-Allow-Credentials: true');
    header('Access-Control-Expose-Headers: Content-Disposition');
    header('Vary: Origin');
}
header('Access-Control-Allow-Methods: GET, OPTIONS');
header('Access-Control-Allow-Headers: X-Session-Id');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: private, no-store');
header('Referrer-Policy: no-referrer');
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'OPTIONS') {
    http_response_code(204);
    exit;
}

function file_refuse(int $code, string $message): void
{
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'");
    echo json_encode(['success' => false, 'message' => $message]);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    file_refuse(405, 'Method not allowed.');
}

const FILE_KINDS = ['project_file', 'payment', 'agreement', 'admin_agreement', 'quote_attachment', 'resume', 'licence_proof', 'licence_qr'];

$kind = (string) ($_GET['kind'] ?? '');
$id   = (int) ($_GET['id'] ?? $_GET['project'] ?? $_GET['application'] ?? 0);
$i    = max(0, (int) ($_GET['i'] ?? 0));
if (!in_array($kind, FILE_KINDS, true) || $id <= 0) {
    file_refuse(400, 'Which file? kind and id are required.');
}

$pdo = require __DIR__ . '/connection.php';

/* ------------------------------------------------------------ who asks --- */
$user = null;
$via  = 'session';
if (guard_session_token() !== '') {
    $user = guard_user($pdo);
} elseif (isset($_GET['t'])) {
    $via = 'link';
    $uid = (int) ($_GET['u'] ?? 0);
    $exp = (int) ($_GET['e'] ?? 0);
    $sig = (string) $_GET['t'];
    if ($uid > 0 && $exp >= time() && $exp <= time() + GUARD_FILE_LINK_TTL + 60
        && hash_equals(guard_file_sig($pdo, $kind, $id, $i, $uid, $exp), $sig)) {
        $st = $pdo->prepare("SELECT id, name, email, role, privileges, disabled_at FROM users WHERE id = :id LIMIT 1");
        $st->execute([':id' => $uid]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        if ($row && empty($row['disabled_at'])) {
            unset($row['disabled_at']);
            $user = $row;
        }
    } elseif ($uid > 0 && $exp > 0 && $exp < time()) {
        file_refuse(410, 'This link has expired. Open the file again from the portal.');
    }
}
if ($user === null) {
    guard_rate_limit($pdo, 'file-denied', 30, 600);
    file_refuse(401, 'Please sign in to open this file.');
}

$isStaff = $kind === 'licence_qr' || guard_can($user, ['resume' => 'hiring', 'licence_proof' => 'licences'][$kind] ?? 'projects');

/* --------------------------------------------------------- which file --- */
$path = null;
$downloadName = null;
$owner = null; // project owner's email, null for staff-only kinds

if ($kind === 'resume') {
    $st = $pdo->prepare("SELECT resume_path, resume_name FROM job_application WHERE id = :id");
    $st->execute([':id' => $id]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    if ($row) {
        $path = (string) $row['resume_path'];
        $downloadName = (string) ($row['resume_name'] ?? '');
    }
} elseif ($kind === 'licence_qr') {
    $path = (string) $pdo->query('SELECT qr_path FROM licence_pay WHERE id = 1')->fetchColumn();
    $downloadName = 'Payment QR';
} elseif ($kind === 'licence_proof') {
    $st = $pdo->prepare('SELECT o.pay_proof, o.ref, u.email FROM licence_order o JOIN users u ON u.id = o.user_id WHERE o.id = :id');
    $st->execute([':id' => $id]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    if ($row) {
        $path = (string) $row['pay_proof'];
        $downloadName = 'Payment ' . $row['ref'];
        $owner = (string) $row['email'];
    }
} elseif ($kind === 'project_file') {
    $st = $pdo->prepare(
        "SELECT f.path, f.original_name, p.user_email FROM project_file f JOIN portal_projects p ON p.id = f.project_id WHERE f.id = :id"
    );
    $st->execute([':id' => $id]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    if ($row) {
        $path = (string) $row['path'];
        $downloadName = (string) $row['original_name'];
        $owner = (string) $row['user_email'];
    }
} else {
    $st = $pdo->prepare("SELECT user_email, file_path, payment_screenshot, signed_agreement, admin_agreement_file FROM portal_projects WHERE id = :id");
    $st->execute([':id' => $id]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    if ($row) {
        $owner = (string) $row['user_email'];
        if ($kind === 'quote_attachment') {
            $raw = trim((string) ($row['file_path'] ?? ''));
            $list = [];
            if ($raw !== '') {
                $dec = str_starts_with($raw, '[') ? json_decode($raw, true) : null;
                $list = is_array($dec) ? array_values($dec) : [$raw];
            }
            $path = isset($list[$i]) && is_string($list[$i]) ? $list[$i] : null;
        } else {
            $col = ['payment' => 'payment_screenshot', 'agreement' => 'signed_agreement', 'admin_agreement' => 'admin_agreement_file'][$kind];
            $path = (string) ($row[$col] ?? '');
        }
    }
}

/* ------------------------------------------------------------- allowed --- */
$allowed = $isStaff || ($kind !== 'resume' && $owner !== null && strcasecmp($owner, (string) $user['email']) === 0);
if (!$allowed) {
    guard_log($pdo, $user, 'file.denied', [
        'category' => 'security', 'level' => 'warning',
        'target'   => [$kind, $id],
        'summary'  => 'Refused to open a ' . str_replace('_', ' ', $kind) . ' file that is not theirs (#' . $id . ')',
        'meta'     => ['via' => $via, 'i' => $i],
    ]);
    // Same answer as a missing file: do not confirm that it exists.
    file_refuse(404, 'File not found.');
}

// Only ever a file inside api/uploads, after resolving the stored path.
$full = $path !== null && $path !== '' ? guard_path_within($path, __DIR__ . '/uploads') : null;
if ($full === null) {
    file_refuse(404, 'File not found.');
}

/* --------------------------------------------------------------- serve --- */
$ext = strtolower((string) pathinfo($full, PATHINFO_EXTENSION));
$types = [
    'png' => 'image/png', 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'webp' => 'image/webp',
    'gif' => 'image/gif', 'avif' => 'image/avif', 'heic' => 'image/heic', 'bmp' => 'image/bmp',
    'pdf' => 'application/pdf',
    'doc' => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'xls' => 'application/vnd.ms-excel',
    'xlsx' => 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'ppt' => 'application/vnd.ms-powerpoint',
    'pptx' => 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    'txt' => 'text/plain; charset=utf-8', 'csv' => 'text/csv; charset=utf-8',
    'zip' => 'application/zip',
];
$type = $types[$ext] ?? 'application/octet-stream';
$inline = in_array($ext, ['png', 'jpg', 'jpeg', 'webp', 'gif', 'avif', 'bmp', 'pdf'], true);

if ($downloadName === null || $downloadName === '') {
    // Stored names are <digits>_<original stem>.<ext>; show the original part.
    $base = basename($full);
    $downloadName = preg_match('/^\d{6,}_(?:\d+_)?(?:[0-9a-f]{8}_)?(.+)$/', $base, $m) ? $m[1] : $base;
}
$downloadName = str_replace(['"', '\\', "\r", "\n"], '', $downloadName);
if (strtolower((string) pathinfo($downloadName, PATHINFO_EXTENSION)) !== $ext) {
    $downloadName .= '.' . $ext;
}
$ascii = preg_replace('/[^A-Za-z0-9._ -]+/', '_', $downloadName);

if ($kind === 'resume') {
    guard_log($pdo, $user, 'file.resume_opened', [
        'category' => 'admin', 'target' => ['job_application', $id],
        'summary'  => 'Opened the CV of application #' . $id,
    ]);
}

header('Content-Type: ' . $type);
header('Content-Disposition: ' . ($inline ? 'inline' : 'attachment') . '; filename="' . $ascii . '"; filename*=UTF-8\'\'' . rawurlencode($downloadName));
/* Chrome refuses to show a PDF in a sandboxed document, so PDFs (which open
   in the browser's own isolated viewer, not in this site's origin) get a
   policy without sandbox; everything else stays sandboxed. */
if ($type === 'application/pdf') {
    header("Content-Security-Policy: default-src 'none'; frame-ancestors 'self'");
} else {
    header('Content-Security-Policy: sandbox');
}
header('Content-Length: ' . (string) filesize($full));
readfile($full);
