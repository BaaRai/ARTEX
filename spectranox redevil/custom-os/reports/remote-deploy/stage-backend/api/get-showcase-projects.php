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

    $stmt = $pdo->query("SELECT id, project_image, title, description, problem, solution, preview_images, tech_stack, year, country_code, categories, sort_order FROM showcase_project ORDER BY sort_order ASC, id ASC");
    $projects = $stmt->fetchAll(PDO::FETCH_ASSOC);

    http_response_code(200);
    echo json_encode(['success' => true, 'projects' => $projects]);
} catch (Throwable $e) {
    http_response_code(500);
    error_log('[spectranox] get-showcase-projects.php failed: ' . $e->getMessage());
    echo json_encode(['success' => false, 'message' => 'Something went wrong. Please try again.']);
}
