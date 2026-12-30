<?php
/**
 * Spectranox — Manage Internships API
 * Handles GET, ADD, EDIT, DELETE for careers internships / open positions.
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['GET', 'POST']);

$pdo = require __DIR__ . '/connection.php';

/* Anyone could add, edit or delete public job listings. */
/* The full list (closed roles, application counts) is staff-only too; the
   public careers page reads open roles from get-internships.php. */
$user = guard_require_privilege($pdo, 'hiring');

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

if ($method === 'GET') {
    try {
        $stmt = $pdo->query(
            "SELECT i.id, i.title, i.slug, i.department, i.type, i.experience, i.location,
                    i.summary, i.description, i.responsibilities, i.requirements,
                    i.salary_range, i.is_open, i.sort_order, i.created_at,
                    (SELECT COUNT(*) FROM job_application a WHERE a.job_id = i.id) AS application_count
             FROM internships i
             ORDER BY i.sort_order ASC, i.id ASC"
        );
        $internships = $stmt->fetchAll(PDO::FETCH_ASSOC);

        echo json_encode(['success' => true, 'internships' => $internships]);
    } catch (Throwable $e) {
        error_log('[spectranox] internships list failed: ' . $e->getMessage());
        http_response_code(500);
        echo json_encode(['success' => false, 'message' => 'Could not load the openings.']);
    }
    exit;
}

if ($method === 'POST') {
    $data = guard_body();

    // Plain text, capped to the column sizes.
    $action     = guard_str($data['action'] ?? $_GET['action'] ?? '', 20);
    $id         = (int)($data['id'] ?? 0);
    $title      = guard_str($data['title'] ?? '', 100);
    $department = guard_str($data['department'] ?? '', 100);
    $type       = guard_str($data['type'] ?? 'Full-time', 50);
    $experience = guard_str($data['experience'] ?? '', 50);
    $location   = guard_str($data['location'] ?? 'Remote', 100);
    $summary    = guard_str($data['summary'] ?? '', 2000);
    $descr      = guard_str($data['description'] ?? '', 10000);
    $resp       = guard_str($data['responsibilities'] ?? '', 10000);
    $reqs       = guard_str($data['requirements'] ?? '', 10000);
    $salary     = guard_str($data['salary_range'] ?? '', 120);
    /* "0", 0, false and "false" all mean closed. !empty("false") used to
       read a form's "false" as open. */
    $openRaw    = $data['is_open'] ?? 1;
    $isOpen     = in_array(strtolower(trim((string) (is_bool($openRaw) ? (int) $openRaw : $openRaw))), ['0', 'false', 'no', 'off', ''], true) ? 0 : 1;

    /* The slug is what /careers/:slug resolves against, so it is derived
       from the title and suffixed with the row id to keep two identically
       named roles apart. */
    $slugify = static function (string $title, int $id): string {
        $base = strtolower(trim((string)preg_replace('/[^a-z0-9]+/i', '-', $title), '-'));
        if ($base === '') { $base = 'role'; }
        return $id > 0 ? $base . '-' . $id : $base;
    };

    if ($action === 'add') {
        if ($title === '') {
            echo json_encode(['success' => false, 'message' => 'Internship title is required.']);
            exit;
        }
        try {
            $next = (int)$pdo->query("SELECT COALESCE(MAX(sort_order), 0) + 1 FROM internships")->fetchColumn();
            $stmt = $pdo->prepare(
                "INSERT INTO internships
                    (title, department, type, experience, location, summary, description,
                     responsibilities, requirements, salary_range, is_open, sort_order)
                 VALUES
                    (:title, :dept, :type, :exp, :loc, :summary, :descr,
                     :resp, :reqs, :salary, :open, :sort)"
            );
            $stmt->execute([
                ':title'   => $title,
                ':dept'    => $department,
                ':type'    => $type,
                ':exp'     => $experience,
                ':loc'     => $location,
                ':summary' => $summary,
                ':descr'   => $descr,
                ':resp'    => $resp,
                ':reqs'    => $reqs,
                ':salary'  => $salary,
                ':open'    => $isOpen,
                ':sort'    => $next,
            ]);
            $newId = (int)$pdo->lastInsertId();
            $pdo->prepare("UPDATE internships SET slug = :slug WHERE id = :id")
                ->execute([':slug' => $slugify($title, $newId), ':id' => $newId]);
            guard_log($pdo, $user, 'job.create', [
                'category' => 'content', 'target' => ['job', $newId],
                'summary'  => 'Added opening #' . $newId . ' (' . $title . ')' . ($isOpen ? '' : ', closed'),
            ]);
            echo json_encode(['success' => true, 'message' => 'Internship position added successfully!', 'id' => $newId]);
        } catch (Throwable $e) {
            error_log('[spectranox] internship add failed: ' . $e->getMessage());
            echo json_encode(['success' => false, 'message' => 'Failed to add internship.']);
        }
        exit;
    }

    if ($action === 'edit' && $id > 0) {
        /* Partial update: only the keys the request sends change. A form that
           sends a subset used to blank the rest and reopen a closed role. */
        $old = $pdo->prepare("SELECT title, is_open FROM internships WHERE id = :id");
        $old->execute([':id' => $id]);
        $before = $old->fetch(PDO::FETCH_ASSOC);
        if (!$before) {
            echo json_encode(['success' => false, 'message' => 'That opening no longer exists.']);
            exit;
        }
        if (array_key_exists('title', $data) && $title === '') {
            echo json_encode(['success' => false, 'message' => 'Internship title is required.']);
            exit;
        }
        $fieldMap = [
            'title'            => ['title', $title],
            'department'       => ['department', $department],
            'type'             => ['type', $type],
            'experience'       => ['experience', $experience],
            'location'         => ['location', $location],
            'summary'          => ['summary', $summary],
            'description'      => ['description', $descr],
            'responsibilities' => ['responsibilities', $resp],
            'requirements'     => ['requirements', $reqs],
            'salary_range'     => ['salary_range', $salary],
            'is_open'          => ['is_open', $isOpen],
        ];
        $sets = [];
        $params = [':id' => $id];
        $changed = [];
        foreach ($fieldMap as $key => [$col, $val]) {
            if (!array_key_exists($key, $data)) { continue; }
            $sets[] = "$col = :$col";
            $params[":$col"] = $val;
            $changed[] = $key;
        }
        $newTitle = in_array('title', $changed, true) ? $title : (string) $before['title'];
        $newOpen  = in_array('is_open', $changed, true) ? $isOpen : (int) $before['is_open'];
        if (in_array('title', $changed, true)) {
            $sets[] = 'slug = :slug';
            $params[':slug'] = $slugify($title, $id);
        }
        if (!$sets) {
            echo json_encode(['success' => false, 'message' => 'Nothing to update.']);
            exit;
        }
        try {
            $pdo->prepare("UPDATE internships SET " . implode(', ', $sets) . " WHERE id = :id")->execute($params);
            guard_log($pdo, $user, 'job.update', [
                'category' => 'content', 'target' => ['job', $id],
                'summary'  => 'Updated opening #' . $id . ' (' . $newTitle . ')'
                    . ((int) $before['is_open'] !== $newOpen ? ($newOpen ? ', reopened' : ', closed') : ''),
                'meta'     => ['fields' => $changed],
            ]);
            echo json_encode(['success' => true, 'message' => 'Internship position updated successfully!']);
        } catch (Throwable $e) {
            error_log('[spectranox] internship edit failed: ' . $e->getMessage());
            echo json_encode(['success' => false, 'message' => 'Failed to update internship.']);
        }
        exit;
    }

    if ($action === 'delete' && $id > 0) {
        try {
            /* Take the applications and their resumes with it, rather than
               leaving rows pointing at a role that no longer exists. */
            $t = $pdo->prepare("SELECT title FROM internships WHERE id = :id");
            $t->execute([':id' => $id]);
            $oldTitle = $t->fetchColumn();
            if ($oldTitle === false) {
                echo json_encode(['success' => false, 'message' => 'That opening no longer exists.']);
                exit;
            }
            $find = $pdo->prepare("SELECT resume_path FROM job_application WHERE job_id = :id");
            $find->execute([':id' => $id]);
            $paths = $find->fetchAll(PDO::FETCH_COLUMN);

            $pdo->prepare("DELETE FROM job_application WHERE job_id = :id")->execute([':id' => $id]);
            $pdo->prepare("DELETE FROM internships WHERE id = :id")->execute([':id' => $id]);

            /* Resumes live in uploads/resumes (old) or the private folder
               (since 2026-12-11); guard_unlink_within() deletes only inside
               uploads/, after resolving the path. */
            foreach ($paths as $rel) {
                if (!$rel) { continue; }
                guard_unlink_within((string) $rel, __DIR__ . '/uploads');
            }
            guard_log($pdo, $user, 'job.delete', [
                'category' => 'content', 'level' => 'notice', 'target' => ['job', $id],
                'summary'  => 'Deleted opening #' . $id . ' (' . $oldTitle . ') and ' . count($paths) . ' application(s)',
            ]);
            echo json_encode(['success' => true, 'message' => 'Position and its applications deleted.']);
        } catch (Throwable $e) {
            error_log('[spectranox] internship delete failed: ' . $e->getMessage());
            echo json_encode(['success' => false, 'message' => 'Failed to delete internship.']);
        }
        exit;
    }

    echo json_encode(['success' => false, 'message' => 'Invalid action']);
    exit;
}
