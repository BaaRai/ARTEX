<?php
/**
 * Spectranox — Manage Showcase Projects API
 * Handles GET, ADD, EDIT, DELETE for homepage recent projects.
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['GET', 'POST']);

$pdo = require __DIR__ . '/connection.php';

/* Anyone could rewrite the homepage project showcase. */
$user = null;
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
    $user = guard_require_privilege($pdo, 'content');
}

const SHOWCASE_IMAGE_MAX = 10 * 1024 * 1024;

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

if ($method === 'GET') {
    try {
        $stmt = $pdo->query("SELECT id, project_image, title, description, problem, solution, preview_images, tech_stack, year, country_code, categories, sort_order FROM showcase_project ORDER BY sort_order ASC, id ASC");
        $projects = $stmt->fetchAll(PDO::FETCH_ASSOC);

        echo json_encode(['success' => true, 'projects' => $projects]);
    } catch (Throwable $e) {
        error_log('[spectranox] showcase list failed: ' . $e->getMessage());
        http_response_code(500);
        echo json_encode(['success' => false, 'message' => 'Could not load the showcase.']);
    }
    exit;
}

if ($method === 'POST') {
    $data = guard_body();

    $action     = guard_str($data['action'] ?? $_GET['action'] ?? '', 20);
    $id         = (int)($data['id'] ?? 0);
    // Plain text, capped to the column sizes (tags stripped: nothing here is markup).
    $title      = guard_str($data['title'] ?? '', 255);
    $description = guard_str($data['description'] ?? '', 5000);
    $problem    = guard_str($data['problem'] ?? '', 8000);
    $solution   = guard_str($data['solution'] ?? '', 8000);
    $tech_stack = guard_str($data['tech_stack'] ?? '', 255);
    $year       = max(1990, min(2100, (int)($data['year'] ?? date('Y'))));
    $categories = guard_str($data['categories'] ?? 'Websites', 255);
    // ISO 3166-1 alpha-2, lowercased. Anything else is stored as NULL rather
    // than half-saved, so the front end never has to guess.
    $countryRaw  = strtolower(trim((string)($data['country_code'] ?? '')));
    $countryCode = preg_match('/^[a-z]{2}$/', $countryRaw) ? $countryRaw : null;
    $imageUrl   = guard_url($data['project_image'] ?? '', 255);
    if ($imageUrl === null && in_array($action, ['add', 'edit'], true)) {
        echo json_encode(['success' => false, 'message' => 'The image link must be a web address (https://…) or a site path.']);
        exit;
    }
    $imageUrl = (string) $imageUrl;

    $uploadDir = __DIR__ . '/uploads/';
    $ensureUploadDir = static function () use ($uploadDir) {
        if (!is_dir($uploadDir)) {
            mkdir($uploadDir, 0755, true);
        }
    };

    // Handle File Upload if provided
    if (isset($_FILES['project_image_file']) && ($_FILES['project_image_file']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
        guard_upload_require($_FILES['project_image_file'], GUARD_UPLOAD_IMAGES, SHOWCASE_IMAGE_MAX);
        $ensureUploadDir();
        $fileTmp  = $_FILES['project_image_file']['tmp_name'];
        $fileName = guard_upload_name((string) $_FILES['project_image_file']['name'], GUARD_UPLOAD_IMAGES);
        if ($fileName === null) {
            guard_upload_refuse((string) $_FILES['project_image_file']['name'], GUARD_UPLOAD_IMAGES);
        }
        $targetPath = $uploadDir . $fileName;
        if (move_uploaded_file($fileTmp, $targetPath)) {
            $imageUrl = 'uploads/' . $fileName;
        }
    }

    /* ---- Preview screenshots (up to 8) ----
       The client sends the paths it wants to keep in `preview_images_keep`
       (a JSON array) plus any new files in `preview_files[]`. We move the new
       files, append them to the kept list, cap at 8, and store the result as a
       JSON array in `preview_images`. When the field is absent from the request
       (e.g. an older client), $previewImagesJson stays null and the column is
       left untouched on edit. */
    $previewImagesJson = null;
    $hasPreviewField = array_key_exists('preview_images_keep', $data)
        || isset($_FILES['preview_files']);
    if ($hasPreviewField) {
        $keep = [];
        $keepRaw = $data['preview_images_keep'] ?? '[]';
        if (is_array($keepRaw)) {
            $keep = $keepRaw;
        } else {
            $decoded = json_decode((string)$keepRaw, true);
            if (is_array($decoded)) {
                $keep = $decoded;
            }
        }
        // sanitise kept paths: strings that are safe links only
        $keep = array_values(array_filter(array_map(
            static fn($p) => is_string($p) ? (string) guard_url($p, 255) : '',
            $keep
        )));

        if (isset($_FILES['preview_files']) && is_array($_FILES['preview_files']['name'])) {
            $ensureUploadDir();
            $count = count($_FILES['preview_files']['name']);
            for ($i = 0; $i < $count; $i++) {
                if (($_FILES['preview_files']['error'][$i] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
                    continue;
                }
                guard_upload_require([
                    'name' => $_FILES['preview_files']['name'][$i], 'tmp_name' => $_FILES['preview_files']['tmp_name'][$i],
                    'error' => $_FILES['preview_files']['error'][$i], 'size' => $_FILES['preview_files']['size'][$i],
                ], GUARD_UPLOAD_IMAGES, SHOWCASE_IMAGE_MAX);
                $tmp  = $_FILES['preview_files']['tmp_name'][$i];
                $name = guard_upload_name((string) $_FILES['preview_files']['name'][$i], GUARD_UPLOAD_IMAGES, 'preview_');
                if ($name === null) {
                    guard_upload_refuse((string) $_FILES['preview_files']['name'][$i], GUARD_UPLOAD_IMAGES);
                }
                if (move_uploaded_file($tmp, $uploadDir . $name)) {
                    $keep[] = 'uploads/' . $name;
                }
            }
        }
        $keep = array_slice($keep, 0, 8);
        $previewImagesJson = json_encode(array_values($keep));
    }

    if ($action === 'add') {
        if ($title === '') {
            echo json_encode(['success' => false, 'message' => 'Project title is required.']);
            exit;
        }
        try {
            // Append: a new project lands at the end of the running order.
            $next = (int)$pdo->query("SELECT COALESCE(MAX(sort_order), 0) + 1 FROM showcase_project")->fetchColumn();
            $stmt = $pdo->prepare(
                "INSERT INTO showcase_project (project_image, title, description, problem, solution, preview_images, tech_stack, year, country_code, categories, sort_order)
                 VALUES (:image, :title, :description, :problem, :solution, :previews, :tech, :year, :country, :cats, :sort)"
            );
            $stmt->execute([
                ':image' => $imageUrl ?: 'Project-1.png',
                ':title' => $title,
                ':description' => $description,
                ':problem' => $problem,
                ':solution' => $solution,
                ':previews' => $previewImagesJson ?? '[]',
                ':tech'  => $tech_stack,
                ':year'  => $year,
                ':country' => $countryCode,
                ':cats'  => $categories,
                ':sort'  => $next
            ]);
            $newId = (int) $pdo->lastInsertId();
            guard_log($pdo, $user, 'showcase.create', [
                'category' => 'content', 'target' => ['showcase_project', $newId],
                'summary'  => 'Added showcase project #' . $newId . ' (' . $title . ')',
            ]);
            echo json_encode(['success' => true, 'message' => 'Showcase project added successfully!', 'id' => $newId]);
        } catch (Throwable $e) {
            error_log('[spectranox] showcase add failed: ' . $e->getMessage());
            echo json_encode(['success' => false, 'message' => 'Failed to add showcase project.']);
        }
        exit;
    }

    if ($action === 'edit' && $id > 0) {
        if ($title === '') {
            echo json_encode(['success' => false, 'message' => 'Project title is required.']);
            exit;
        }
        $exists = $pdo->prepare("SELECT id FROM showcase_project WHERE id = :id");
        $exists->execute([':id' => $id]);
        if (!$exists->fetchColumn()) {
            echo json_encode(['success' => false, 'message' => 'That project no longer exists.']);
            exit;
        }
        try {
            // Build the SET clause from only the fields we actually want to
            // touch: the image is updated only when a new one was supplied, and
            // the preview list only when the request carried that field.
            $sets = [
                'title = :title',
                'description = :description',
                'problem = :problem',
                'solution = :solution',
                'tech_stack = :tech',
                'year = :year',
                'country_code = :country',
                'categories = :cats',
            ];
            $params = [
                ':title' => $title,
                ':description' => $description,
                ':problem' => $problem,
                ':solution' => $solution,
                ':tech'  => $tech_stack,
                ':year'  => $year,
                ':country' => $countryCode,
                ':cats'  => $categories,
                ':id'    => $id,
            ];
            if ($imageUrl !== '') {
                $sets[] = 'project_image = :image';
                $params[':image'] = $imageUrl;
            }
            if ($previewImagesJson !== null) {
                $sets[] = 'preview_images = :previews';
                $params[':previews'] = $previewImagesJson;
            }
            $stmt = $pdo->prepare(
                "UPDATE showcase_project SET " . implode(', ', $sets) . " WHERE id = :id"
            );
            $stmt->execute($params);
            guard_log($pdo, $user, 'showcase.update', [
                'category' => 'content', 'target' => ['showcase_project', $id],
                'summary'  => 'Updated showcase project #' . $id . ' (' . $title . ')',
            ]);
            echo json_encode(['success' => true, 'message' => 'Showcase project updated successfully!']);
        } catch (Throwable $e) {
            error_log('[spectranox] showcase edit failed: ' . $e->getMessage());
            echo json_encode(['success' => false, 'message' => 'Failed to update showcase project.']);
        }
        exit;
    }

    if ($action === 'reorder') {
        // Expects `order`: the project ids in the sequence they should appear.
        // Sent as JSON, or as a comma-separated string when posted via FormData.
        $order = $data['order'] ?? '';
        if (is_string($order)) {
            $order = array_filter(array_map('intval', explode(',', $order)));
        }
        if (is_array($order)) {
            $order = array_values(array_unique(array_filter(array_map('intval', $order), static fn($v) => $v > 0)));
        }
        if (!is_array($order) || count($order) === 0) {
            echo json_encode(['success' => false, 'message' => 'No order supplied.']);
            exit;
        }
        try {
            $pdo->beginTransaction();
            $stmt = $pdo->prepare("UPDATE showcase_project SET sort_order = :pos WHERE id = :id");
            foreach (array_values($order) as $pos => $pid) {
                $stmt->execute([':pos' => $pos + 1, ':id' => (int)$pid]);
            }
            $pdo->commit();
            guard_log($pdo, $user, 'showcase.reorder', [
                'category' => 'content', 'target' => ['showcase_project', null],
                'summary'  => 'Reordered the homepage showcase (' . count($order) . ' projects)',
                'meta'     => ['order' => array_map('intval', array_values($order))],
            ]);
            echo json_encode(['success' => true, 'message' => 'Order saved.']);
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) { $pdo->rollBack(); }
            error_log('[spectranox] showcase reorder failed: ' . $e->getMessage());
            echo json_encode(['success' => false, 'message' => 'Failed to save order.']);
        }
        exit;
    }

    if ($action === 'delete' && $id > 0) {
        try {
            $find = $pdo->prepare("SELECT title, project_image, preview_images FROM showcase_project WHERE id = :id");
            $find->execute([':id' => $id]);
            $row = $find->fetch(PDO::FETCH_ASSOC);
            $oldTitle = $row ? $row['title'] : false;
            if ($oldTitle === false) {
                echo json_encode(['success' => false, 'message' => 'That project no longer exists.']);
                exit;
            }
            $stmt = $pdo->prepare("DELETE FROM showcase_project WHERE id = :id");
            $stmt->execute([':id' => $id]);
            /* its uploaded cover and previews go with it, unless another row
               still uses them (the bundled default Project-1.png is not in
               uploads/ and is never touched) */
            $owned = [(string) ($row['project_image'] ?? '')];
            $prev = json_decode((string) ($row['preview_images'] ?? ''), true);
            if (is_array($prev)) {
                foreach ($prev as $pv) { if (is_string($pv)) { $owned[] = $pv; } }
            }
            $filesRemoved = guard_delete_owned_uploads($pdo, $owned);
            guard_log($pdo, $user, 'showcase.delete', [
                'category' => 'content', 'level' => 'notice', 'target' => ['showcase_project', $id],
                'summary'  => 'Deleted showcase project #' . $id . ' (' . $oldTitle . ')',
                'meta'     => ['files_removed' => $filesRemoved],
            ]);
            echo json_encode(['success' => true, 'message' => 'Showcase project deleted successfully!']);
        } catch (Throwable $e) {
            error_log('[spectranox] showcase delete failed: ' . $e->getMessage());
            echo json_encode(['success' => false, 'message' => 'Failed to delete showcase project.']);
        }
        exit;
    }

    echo json_encode(['success' => false, 'message' => 'Invalid action']);
    exit;
}
