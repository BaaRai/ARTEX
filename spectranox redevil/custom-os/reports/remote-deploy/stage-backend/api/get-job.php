<?php
/**
 * Spectranox — single job listing, by slug or id.
 *
 * Backs the /careers/:slug detail page. Closed roles are still returned so a
 * shared or bookmarked link resolves to the page rather than a 404; the
 * frontend reads is_open and hides the application form instead.
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['GET']);

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Method not allowed.']);
    exit;
}

$slug = trim((string) ($_GET['slug'] ?? ''));
$id   = (int) ($_GET['id'] ?? 0);

if ($slug === '' && $id <= 0) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'A slug or id is required.']);
    exit;
}

try {
    $pdo = require __DIR__ . '/connection.php';

    if ($slug !== '') {
        $stmt = $pdo->prepare("SELECT * FROM internships WHERE slug = :slug LIMIT 1");
        $stmt->execute([':slug' => $slug]);
    } else {
        $stmt = $pdo->prepare("SELECT * FROM internships WHERE id = :id LIMIT 1");
        $stmt->execute([':id' => $id]);
    }

    $job = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$job) {
        http_response_code(404);
        echo json_encode(['success' => false, 'message' => 'That role could not be found.']);
        exit;
    }

    /* responsibilities and requirements are stored one item per line, which is
       what the portal textareas produce. Split here so the page does not have
       to know the storage format. */
    foreach (['responsibilities', 'requirements'] as $field) {
        $raw = (string) ($job[$field] ?? '');
        $job[$field . '_list'] = array_values(array_filter(
            array_map(static fn ($l) => trim(ltrim(trim($l), "-*\xE2\x80\xA2 ")), preg_split('/\r\n|\r|\n/', $raw)),
            static fn ($l) => $l !== ''
        ));
    }

    $job['is_open'] = (int) ($job['is_open'] ?? 1);

    /* Sibling roles for the "other openings" strip at the foot of the page. */
    $others = $pdo->prepare(
        "SELECT id, slug, title, department, type, experience, location
         FROM internships
         WHERE id <> :id AND is_open = 1
         ORDER BY sort_order ASC, id ASC
         LIMIT 4"
    );
    $others->execute([':id' => (int) $job['id']]);

    http_response_code(200);
    echo json_encode([
        'success' => true,
        'job'     => $job,
        'others'  => $others->fetchAll(PDO::FETCH_ASSOC),
    ]);
} catch (Throwable $e) {
    http_response_code(500);
    error_log('[spectranox] get-job.php failed: ' . $e->getMessage());
    echo json_encode(['success' => false, 'message' => 'Something went wrong. Please try again.']);
}
