<?php
/**
 * Spectranox — written client reviews.
 *
 * GET/POST action=list [page_path]   public: reviews, newest first
 * POST action=add | edit | delete    admin / super_admin
 */
declare(strict_types=1);

// ----- Headers / CORS -----
require_once __DIR__ . '/_guard.php';
guard_cors(['GET', 'POST']);

function respond(int $code, bool $success, string $message, array $data = []): void
{
    http_response_code($code);
    echo json_encode(array_merge(['success' => $success, 'message' => $message], $data));
    exit;
}

const REVIEW_IMAGE_MAX = 5 * 1024 * 1024;

$input  = guard_body();
$action = guard_str($input['action'] ?? $_GET['action'] ?? 'list', 20);

try {
    $pdo = require __DIR__ . '/connection.php';

    if ($action === 'list') {
        $pagePath = guard_str($input['page_path'] ?? $_GET['page_path'] ?? '', 190);
        if ($pagePath !== '') {
            $stmt = $pdo->prepare("SELECT * FROM client_reviews WHERE page_path = :page_path ORDER BY id DESC");
            $stmt->execute([':page_path' => $pagePath]);
        } else {
            $stmt = $pdo->query("SELECT * FROM client_reviews ORDER BY id DESC");
        }
        $reviews = $stmt->fetchAll(PDO::FETCH_ASSOC);
        respond(200, true, 'Reviews retrieved.', ['reviews' => $reviews]);
    }

    /* Everything else changes the public site: admin or super admin, from the
       session (X-Session-Id header or session_id in the body/query), and only
       by POST. */
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        respond(405, false, 'Method not allowed.');
    }
    $session = guard_user($pdo);
    if ($session === null) {
        respond(401, false, 'Session ID is required.');
    }
    if (!guard_can($session, 'content')) {
        guard_log($pdo, $session, 'access_denied', [
            'category' => 'security', 'level' => 'warning',
            'summary'  => 'Tried to ' . $action . ' a client review without permission',
        ]);
        respond(403, false, 'You do not have access to this.');
    }

    /** The review fields from the request, cleaned and length-capped to the columns. */
    $fields = static function (array $input): array {
        $avatar = guard_url($input['avatar_url'] ?? '', 255);
        if ($avatar === null) {
            respond(422, false, 'The avatar link must be a web address (https://…) or a site path.');
        }
        return [
            'client_name'    => guard_str($input['client_name'] ?? '', 100),
            'client_role'    => guard_str($input['client_role'] ?? '', 100),
            'client_company' => guard_str($input['client_company'] ?? '', 100),
            'client_country' => guard_str($input['client_country'] ?? '', 100),
            'quote'          => guard_str($input['quote'] ?? '', 5000),
            'rating'         => max(1, min(5, (int) ($input['rating'] ?? 5))),
            'avatar_url'     => $avatar,
            'page_path'      => guard_str($input['page_path'] ?? 'homepage', 190) ?: 'homepage',
        ];
    };

    /** Store an uploaded avatar and return its path, or null when none was sent. */
    $avatarUpload = static function (): ?string {
        if (!isset($_FILES['avatar_file']) || ($_FILES['avatar_file']['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_NO_FILE) {
            return null;
        }
        guard_upload_require($_FILES['avatar_file'], GUARD_UPLOAD_IMAGES, REVIEW_IMAGE_MAX);
        $uploadDir = __DIR__ . '/uploads/';
        if (!is_dir($uploadDir)) mkdir($uploadDir, 0755, true);
        $fileName = guard_upload_name((string) $_FILES['avatar_file']['name'], GUARD_UPLOAD_IMAGES, 'avatar_');
        if ($fileName === null) {
            guard_upload_refuse((string) $_FILES['avatar_file']['name'], GUARD_UPLOAD_IMAGES);
        }
        if (!move_uploaded_file($_FILES['avatar_file']['tmp_name'], $uploadDir . $fileName)) {
            respond(500, false, 'Could not save the uploaded picture. Please try again.');
        }
        return 'api/uploads/' . $fileName;
    };

    if ($action === 'add') {
        $f = $fields($input);
        if ($f['client_name'] === '' || $f['quote'] === '') {
            respond(422, false, 'Client name and quote are required.');
        }
        $f['avatar_url'] = $avatarUpload() ?? $f['avatar_url'];

        $stmt = $pdo->prepare("INSERT INTO client_reviews (client_name, client_role, client_company, client_country, quote, rating, avatar_url, page_path)
                               VALUES (:client_name, :client_role, :client_company, :client_country, :quote, :rating, :avatar_url, :page_path)");
        $stmt->execute($f);
        $newId = (int) $pdo->lastInsertId();

        guard_log($pdo, $session, 'review.create', [
            'category' => 'content', 'target' => ['review', $newId],
            'summary'  => 'Added client review #' . $newId . ' (' . $f['client_name'] . ') on ' . $f['page_path'],
        ]);
        respond(200, true, 'Client review added successfully!', ['id' => $newId]);
    }

    if ($action === 'edit') {
        $id = (int) ($input['id'] ?? 0);
        $f = $fields($input);
        if ($id <= 0 || $f['client_name'] === '' || $f['quote'] === '') {
            respond(422, false, 'Valid Review ID, Client Name, and Quote are required.');
        }
        $exists = $pdo->prepare("SELECT id FROM client_reviews WHERE id = :id");
        $exists->execute([':id' => $id]);
        if (!$exists->fetchColumn()) {
            respond(404, false, 'That review no longer exists.');
        }
        $f['avatar_url'] = $avatarUpload() ?? $f['avatar_url'];

        $stmt = $pdo->prepare("UPDATE client_reviews SET client_name = :client_name, client_role = :client_role, client_company = :client_company,
                               client_country = :client_country, quote = :quote, rating = :rating, avatar_url = :avatar_url, page_path = :page_path
                               WHERE id = :id");
        $stmt->execute($f + ['id' => $id]);

        guard_log($pdo, $session, 'review.update', [
            'category' => 'content', 'target' => ['review', $id],
            'summary'  => 'Updated client review #' . $id . ' (' . $f['client_name'] . ')',
        ]);
        respond(200, true, 'Client review updated successfully!');
    }

    if ($action === 'delete') {
        $id = (int) ($input['id'] ?? 0);
        if ($id <= 0) {
            respond(422, false, 'Valid Review ID is required.');
        }
        $find = $pdo->prepare("SELECT client_name, avatar_url FROM client_reviews WHERE id = :id");
        $find->execute([':id' => $id]);
        $row = $find->fetch(PDO::FETCH_ASSOC);
        $name = $row ? $row['client_name'] : false;
        if ($name === false) {
            respond(404, false, 'That review no longer exists.');
        }

        $stmt = $pdo->prepare("DELETE FROM client_reviews WHERE id = :id");
        $stmt->execute([':id' => $id]);
        /* its uploaded avatar goes with it, unless another row still uses it */
        $filesRemoved = guard_delete_owned_uploads($pdo, [(string) ($row['avatar_url'] ?? '')]);

        guard_log($pdo, $session, 'review.delete', [
            'category' => 'content', 'level' => 'notice', 'target' => ['review', $id],
            'summary'  => 'Deleted client review #' . $id . ' (' . $name . ')',
            'meta'     => ['files_removed' => $filesRemoved],
        ]);
        respond(200, true, 'Client review deleted successfully!');
    }

    respond(400, false, 'Invalid action specified.');

} catch (Throwable $e) {
    error_log('[spectranox] manage_reviews failed: ' . $e->getMessage());
    respond(500, false, 'Something went wrong. Please try again.');
}
