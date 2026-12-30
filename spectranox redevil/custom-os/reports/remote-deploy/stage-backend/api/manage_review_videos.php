<?php
/**
 * Spectranox — client video reviews.
 *
 * GET/POST action=list               public: every video review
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

const REVIEW_VIDEO_MAX = 200 * 1024 * 1024;
const REVIEW_IMAGE_MAX = 5 * 1024 * 1024;

$input  = guard_body();
$action = guard_str($input['action'] ?? $_GET['action'] ?? 'list', 20);

try {
    $pdo = require __DIR__ . '/connection.php';

    if ($action === 'list') {
        $stmt = $pdo->query("SELECT * FROM client_review_videos ORDER BY id DESC");
        $videos = $stmt->fetchAll(PDO::FETCH_ASSOC);
        respond(200, true, 'Review videos retrieved.', ['videos' => $videos]);
    }

    /* Everything else changes the public site: admin or super admin, from the
       session (X-Session-Id header or session_id in the body/query), POST only. */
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
            'summary'  => 'Tried to ' . $action . ' a video review without permission',
        ]);
        respond(403, false, 'You do not have access to this.');
    }

    /** The fields from the request, cleaned and capped to the column sizes. */
    $fields = static function (array $input): array {
        $urls = [];
        foreach (['video_url', 'thumbnail_url', 'avatar_url'] as $k) {
            $u = guard_url($input[$k] ?? '', 255);
            if ($u === null) {
                respond(422, false, 'Links must be web addresses (https://…) or site paths.');
            }
            $urls[$k] = $u;
        }
        return [
            'client_name'     => guard_str($input['client_name'] ?? '', 100),
            'client_role'     => guard_str($input['client_role'] ?? '', 100),
            'client_company'  => guard_str($input['client_company'] ?? '', 100),
            'client_country'  => guard_str($input['client_country'] ?? '', 100),
            'quote'           => guard_str($input['quote'] ?? '', 5000),
            'video_url'       => $urls['video_url'],
            'thumbnail_url'   => $urls['thumbnail_url'],
            'rating'          => max(1, min(5, (int) ($input['rating'] ?? 5))),
            'duration'        => guard_str($input['duration'] ?? '', 50),
            'highlight'       => guard_str($input['highlight'] ?? '', 100),
            'highlight_label' => guard_str($input['highlight_label'] ?? '', 100),
            'category'        => guard_str($input['category'] ?? '', 100),
            'avatar_url'      => $urls['avatar_url'],
        ];
    };

    /** Store one uploaded file from $_FILES[$key]; null when none was sent. */
    $store = static function (string $key, array $allowed, int $max, string $prefix): ?string {
        if (!isset($_FILES[$key]) || ($_FILES[$key]['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_NO_FILE) {
            return null;
        }
        guard_upload_require($_FILES[$key], $allowed, $max);
        $uploadDir = __DIR__ . '/uploads/';
        if (!is_dir($uploadDir)) mkdir($uploadDir, 0755, true);
        $fileName = guard_upload_name((string) $_FILES[$key]['name'], $allowed, $prefix);
        if ($fileName === null) {
            guard_upload_refuse((string) $_FILES[$key]['name'], $allowed);
        }
        if (!move_uploaded_file($_FILES[$key]['tmp_name'], $uploadDir . $fileName)) {
            respond(500, false, 'Could not save the uploaded file. Please try again.');
        }
        return 'api/uploads/' . $fileName;
    };

    $applyUploads = static function (array $f) use ($store): array {
        $f['video_url']     = $store('video_file', GUARD_UPLOAD_VIDEOS, REVIEW_VIDEO_MAX, 'video_') ?? $f['video_url'];
        $f['thumbnail_url'] = $store('thumbnail_file', GUARD_UPLOAD_IMAGES, REVIEW_IMAGE_MAX, 'thumb_') ?? $f['thumbnail_url'];
        $f['avatar_url']    = $store('avatar_file', GUARD_UPLOAD_IMAGES, REVIEW_IMAGE_MAX, 'avatar_') ?? $f['avatar_url'];
        return $f;
    };

    $hasVideoFile = isset($_FILES['video_file']) && ($_FILES['video_file']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE;

    if ($action === 'add') {
        $f = $fields($input);
        if ($f['client_name'] === '' || ($f['video_url'] === '' && !$hasVideoFile)) {
            respond(422, false, 'Client name and video URL (or uploaded video file) are required.');
        }
        $f = $applyUploads($f);

        $stmt = $pdo->prepare("INSERT INTO client_review_videos (client_name, client_role, client_company, client_country, quote, video_url, thumbnail_url, rating, duration, highlight, highlight_label, category, avatar_url)
                               VALUES (:client_name, :client_role, :client_company, :client_country, :quote, :video_url, :thumbnail_url, :rating, :duration, :highlight, :highlight_label, :category, :avatar_url)");
        $stmt->execute($f);
        $newId = (int) $pdo->lastInsertId();

        guard_log($pdo, $session, 'video_review.create', [
            'category' => 'content', 'target' => ['video_review', $newId],
            'summary'  => 'Added video review #' . $newId . ' (' . $f['client_name'] . ')',
        ]);
        respond(200, true, 'Client review video added successfully!', ['id' => $newId]);
    }

    if ($action === 'edit') {
        $id = (int) ($input['id'] ?? 0);
        $f = $fields($input);
        if ($id <= 0 || $f['client_name'] === '' || ($f['video_url'] === '' && !$hasVideoFile)) {
            respond(422, false, 'Valid Video ID, Client Name, and Video URL (or uploaded video file) are required.');
        }
        $exists = $pdo->prepare("SELECT id FROM client_review_videos WHERE id = :id");
        $exists->execute([':id' => $id]);
        if (!$exists->fetchColumn()) {
            respond(404, false, 'That video review no longer exists.');
        }
        $f = $applyUploads($f);

        $stmt = $pdo->prepare("UPDATE client_review_videos SET client_name = :client_name, client_role = :client_role, client_company = :client_company,
                               client_country = :client_country, quote = :quote, video_url = :video_url, thumbnail_url = :thumbnail_url,
                               rating = :rating, duration = :duration, highlight = :highlight, highlight_label = :highlight_label,
                               category = :category, avatar_url = :avatar_url WHERE id = :id");
        $stmt->execute($f + ['id' => $id]);

        guard_log($pdo, $session, 'video_review.update', [
            'category' => 'content', 'target' => ['video_review', $id],
            'summary'  => 'Updated video review #' . $id . ' (' . $f['client_name'] . ')',
        ]);
        respond(200, true, 'Client review video updated successfully!');
    }

    if ($action === 'delete') {
        $id = (int) ($input['id'] ?? 0);
        if ($id <= 0) {
            respond(422, false, 'Valid Video ID is required.');
        }
        $find = $pdo->prepare("SELECT client_name, video_url, thumbnail_url, avatar_url FROM client_review_videos WHERE id = :id");
        $find->execute([':id' => $id]);
        $row = $find->fetch(PDO::FETCH_ASSOC);
        $name = $row ? $row['client_name'] : false;
        if ($name === false) {
            respond(404, false, 'That video review no longer exists.');
        }

        $stmt = $pdo->prepare("DELETE FROM client_review_videos WHERE id = :id");
        $stmt->execute([':id' => $id]);
        /* its uploaded video, thumbnail and avatar go with it, unless another row still uses them */
        $filesRemoved = guard_delete_owned_uploads($pdo, [
            (string) ($row['video_url'] ?? ''), (string) ($row['thumbnail_url'] ?? ''), (string) ($row['avatar_url'] ?? ''),
        ]);

        guard_log($pdo, $session, 'video_review.delete', [
            'category' => 'content', 'level' => 'notice', 'target' => ['video_review', $id],
            'summary'  => 'Deleted video review #' . $id . ' (' . $name . ')',
            'meta'     => ['files_removed' => $filesRemoved],
        ]);
        respond(200, true, 'Client review video deleted successfully!');
    }

    respond(400, false, 'Invalid action specified.');

} catch (Throwable $e) {
    error_log('[spectranox] manage_review_videos failed: ' . $e->getMessage());
    respond(500, false, 'Something went wrong. Please try again.');
}
