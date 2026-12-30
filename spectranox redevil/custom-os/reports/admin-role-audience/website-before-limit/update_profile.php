<?php
/**
 * Spectranox — update the signed-in user's own name and profile picture.
 *
 * The account is always the one the session belongs to; nothing in the
 * request can name another user, a role, or an email.
 */
declare(strict_types=1);

// ----- Headers / CORS -----
require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_codes.php';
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

const PROFILE_PIC_EXT = ['jpg', 'jpeg', 'png', 'webp', 'gif'];
const PROFILE_PIC_MAX = 5 * 1024 * 1024;

try {
    $pdo = require __DIR__ . '/connection.php';

    // X-Session-Id header, or session_id in the form / JSON body / query.
    $session = guard_user($pdo);
    if ($session === null) {
        respond(401, false, 'Invalid or expired session.');
    }
    guard_rate_limit($pdo, 'update-profile', 20, 300);

    $stmt = $pdo->prepare("SELECT id, name, email, phone, whatsapp, role, privileges, company, contact_verified_at, profile_pic FROM users WHERE id = :id");
    $stmt->execute([':id' => $session['id']]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$user) {
        respond(401, false, 'Invalid or expired session.');
    }

    $body = guard_body();
    $name = guard_str($body['name'] ?? '', 100);

    $userId = (int) $user['id'];
    $newName = ($name !== '') ? $name : $user['name'];
    $profilePicPath = $user['profile_pic'];
    $changed = [];

    // Process profile_pic file upload if provided
    if (isset($_FILES['profile_pic']) && ($_FILES['profile_pic']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
        $problem = guard_upload_check($_FILES['profile_pic'], PROFILE_PIC_EXT, PROFILE_PIC_MAX);
        if ($problem !== null) {
            respond(400, false, $problem);
        }
        $dpDir = __DIR__ . '/usersdp/';
        if (!is_dir($dpDir)) {
            mkdir($dpDir, 0755, true);
        }
        $newFileName = guard_upload_name((string) $_FILES['profile_pic']['name'], PROFILE_PIC_EXT, 'dp_' . $userId . '_');
        if ($newFileName === null) {
            respond(400, false, 'Invalid image format. Allowed formats: JPG, PNG, WEBP, GIF.');
        }
        if (!move_uploaded_file($_FILES['profile_pic']['tmp_name'], $dpDir . $newFileName)) {
            respond(500, false, 'Could not save the picture. Please try again.');
        }
        // Remove the picture this one replaces, but only one that lives in usersdp/.
        $old = (string) ($user['profile_pic'] ?? '');
        if (preg_match('#^api/usersdp/(dp_[A-Za-z0-9_.-]+)$#', $old, $m) && is_file($dpDir . $m[1])) {
            @unlink($dpDir . $m[1]);
        }
        $profilePicPath = 'api/usersdp/' . $newFileName;
        $changed[] = 'profile_pic';
    } elseif (guard_str(is_scalar($body['remove_picture'] ?? null) ? $body['remove_picture'] : '', 1) === '1' && (string) ($user['profile_pic'] ?? '') !== '') {
        if (preg_match('#^api/usersdp/(dp_[A-Za-z0-9_.-]+)$#', (string) $user['profile_pic'], $m) && is_file(__DIR__ . '/usersdp/' . $m[1])) {
            @unlink(__DIR__ . '/usersdp/' . $m[1]);
        }
        $profilePicPath = null;
        $changed[] = 'profile_pic';
    }
    $newCompany = $user['company'] ?? null;
    if (array_key_exists('company', $body)) {
        $newCompany = trim(preg_replace('/[\r\n\t]+/', ' ', guard_str($body['company'], 120))) ?: null;
        if ($newCompany !== ($user['company'] ?? null)) {
            $changed[] = 'company';
        }
    }
    if ($newName !== $user['name']) {
        $changed[] = 'name';
    }

    // Update database
    $updateStmt = $pdo->prepare("UPDATE users SET name = :name, company = :company, profile_pic = :profile_pic WHERE id = :id");
    $updateStmt->execute([
        ':name' => $newName,
        ':company' => $newCompany,
        ':profile_pic' => $profilePicPath,
        ':id' => $userId
    ]);

    if ($changed) {
        guard_log($pdo, $user, 'profile.update', [
            'category' => 'client',
            'target'   => ['user', $userId],
            'summary'  => 'Updated own profile (' . implode(', ', $changed) . ')',
            'meta'     => ['fields' => $changed],
        ]);
    }

    respond(200, true, 'Profile updated successfully!', [
        'user' => [
            'id' => $userId,
            'name' => $newName,
            'email' => $user['email'],
            'phone' => $user['phone'] ?? null,
            'whatsapp' => $user['whatsapp'] ?? null,
            'role' => $user['role'] ?? 'client',
            'privileges' => guard_privileges($user),
            'company' => $newCompany,
            'contact_verified_at' => $user['contact_verified_at'] ?? null,
            'phone_code' => code_by_whatsapp($pdo),
            'profile_pic' => $profilePicPath
        ]
    ]);

} catch (Throwable $e) {
    error_log('[spectranox] update_profile failed: ' . $e->getMessage());
    respond(500, false, 'Something went wrong. Please try again.');
}
