<?php
/**
 * Public headline figure shown on the site ("1.4cr+"). Read-only.
 * The table and its default row are created by the migration block in
 * connection.php; this used to run CREATE TABLE on every request.
 */
declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['GET']);

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    guard_fail(405, 'Method not allowed.');
}

try {
    $pdo = require __DIR__ . '/connection.php';

    $row = $pdo->query("SELECT `number_val` FROM `web_numbers` ORDER BY id LIMIT 1")->fetch();

    if ($row) {
        echo json_encode(['success' => true, 'number_val' => $row['number_val']]);
    } else {
        echo json_encode(['success' => false, 'message' => 'No record found']);
    }
} catch (Throwable $e) {
    error_log('[spectranox] get_web_numbers failed: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'message' => 'Something went wrong. Please try again.']);
}
