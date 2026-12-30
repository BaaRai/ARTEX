<?php
declare(strict_types=1);

/* ONE-OFF bootstrap: connect the Firebase service account to the live licence
   engine (same le_connect() the super-admin page uses), so remote control can
   mint sign-in tokens. Guarded by a one-time secret; DELETES ITSELF on success.
   If it does not self-delete, remove it by hand. Safe to delete any time. */

require __DIR__ . '/_guard.php';
require __DIR__ . '/_licence_engine.php';
$pdo = require __DIR__ . '/connection.php';

const BOOT_SECRET = '0474bf41765c6a4e9049c4a41b42549c';
header('Content-Type: application/json');
header('Cache-Control: no-store, private');

if (!hash_equals(BOOT_SECRET, (string) ($_GET['s'] ?? ''))) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'error' => 'forbidden']);
    exit;
}
$f = $_FILES['file'] ?? null;
if (!is_array($f) || ($f['error'] ?? 1) !== UPLOAD_ERR_OK || (int) $f['size'] > 20000 || !is_uploaded_file((string) $f['tmp_name'])) {
    http_response_code(422);
    echo json_encode(['ok' => false, 'error' => 'POST the service-account.json as form field "file"']);
    exit;
}
try {
    $status = le_connect($pdo, (string) file_get_contents((string) $f['tmp_name']));
    $gone = @unlink(__FILE__);
    echo json_encode(['ok' => true, 'connected' => $status, 'self_deleted' => $gone]);
} catch (Throwable $e) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => $e->getMessage()]);
}
