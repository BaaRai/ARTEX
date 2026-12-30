<?php
declare(strict_types=1);

// ----- Load config -----
// ----- Headers / CORS -----
require_once __DIR__ . '/_guard.php';
guard_cors(['GET']);

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Method not allowed.']);
    exit;
}

try {
    $pdo = require __DIR__ . '/connection.php';

    /* Public list: open roles only. A closed role cannot be applied to
       (apply-job.php refuses it), so it is not listed. Staff see every role
       through GET manage_internships.php. */
    $stmt = $pdo->query("SELECT * FROM internships WHERE is_open = 1 ORDER BY id ASC");
    $internships = $stmt->fetchAll(PDO::FETCH_ASSOC);

    http_response_code(200);
    echo json_encode(['success' => true, 'internships' => $internships]);
} catch (Throwable $e) {
    http_response_code(500);
    error_log('[spectranox] get-internships.php failed: ' . $e->getMessage());
    echo json_encode(['success' => false, 'message' => 'Something went wrong. Please try again.']);
}
