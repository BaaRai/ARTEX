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

    $pagePath = isset($_GET['page_path']) ? trim((string)$_GET['page_path']) : '';

    if ($pagePath !== '') {
        $stmt = $pdo->prepare("SELECT * FROM client_reviews WHERE page_path = :page_path ORDER BY id ASC");
        $stmt->execute([':page_path' => $pagePath]);
    } else {
        $stmt = $pdo->query("SELECT * FROM client_reviews ORDER BY id ASC");
    }

    $reviews = $stmt->fetchAll(PDO::FETCH_ASSOC);

    http_response_code(200);
    echo json_encode(['success' => true, 'reviews' => $reviews]);
} catch (Throwable $e) {
    http_response_code(500);
    error_log('[spectranox] get-client-reviews.php failed: ' . $e->getMessage());
    echo json_encode(['success' => false, 'message' => 'Something went wrong. Please try again.']);
}
