<?php
/**
 * Spectranox — Manage Job Applications API.
 *
 * Backs the portal screen: list applications (optionally filtered by role or
 * status), read one in full, move it through the pipeline, or delete it.
 *
 * Deleting also removes the stored resume, so a deleted application does not
 * leave the applicant's CV sitting on disk.
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['GET', 'POST']);

$pdo    = require __DIR__ . '/connection.php';

/* Job applications contain personal data: admin only. */
$user = guard_require_privilege($pdo, 'hiring');

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

const APPLICATION_STATUSES = ['new', 'shortlisted', 'interviewing', 'hired', 'rejected'];

if ($method === 'GET') {
    try {
        $id = (int) ($_GET['id'] ?? 0);

        if ($id > 0) {
            $stmt = $pdo->prepare(
                "SELECT a.*, i.title AS job_title, i.slug AS job_slug, i.department
                 FROM job_application a
                 LEFT JOIN internships i ON i.id = a.job_id
                 WHERE a.id = :id LIMIT 1"
            );
            $stmt->execute([':id' => $id]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            if (!$row) {
                http_response_code(404);
                echo json_encode(['success' => false, 'message' => 'Application not found.']);
                exit;
            }
            // Signed link through file.php (2026-12-11); resume_path stays for old screens.
            $row['resume_url'] = !empty($row['resume_path']) ? guard_file_url($pdo, $user, 'resume', (int) $row['id']) : null;
            echo json_encode(['success' => true, 'application' => $row]);
            exit;
        }

        $where  = [];
        $params = [];
        if (($job = (int) ($_GET['job_id'] ?? 0)) > 0) {
            $where[] = 'a.job_id = :job';
            $params[':job'] = $job;
        }
        $status = trim((string) ($_GET['status'] ?? ''));
        if ($status !== '' && in_array($status, APPLICATION_STATUSES, true)) {
            $where[] = 'a.status = :status';
            $params[':status'] = $status;
        }
        $sql = "SELECT a.id, a.job_id, a.name, a.email, a.phone, a.status,
                       a.resume_path, a.resume_name, a.created_at,
                       i.title AS job_title, i.department
                FROM job_application a
                LEFT JOIN internships i ON i.id = a.job_id";
        if ($where) {
            $sql .= ' WHERE ' . implode(' AND ', $where);
        }
        $sql .= ' ORDER BY a.created_at DESC, a.id DESC';

        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as &$r) {
            $r['resume_url'] = !empty($r['resume_path']) ? guard_file_url($pdo, $user, 'resume', (int) $r['id']) : null;
            $r['resume_path'] = guard_hide_path($r['resume_path']);
        }
        unset($r);

        /* Counts drive the filter chips, so they are taken across the whole
           table rather than the filtered slice. */
        $counts = ['all' => 0];
        foreach (APPLICATION_STATUSES as $s) {
            $counts[$s] = 0;
        }
        foreach ($pdo->query("SELECT status, COUNT(*) c FROM job_application GROUP BY status") as $r) {
            $counts[$r['status']] = (int) $r['c'];
            $counts['all'] += (int) $r['c'];
        }

        echo json_encode(['success' => true, 'applications' => $rows, 'counts' => $counts]);
    } catch (Throwable $e) {
        error_log('[spectranox] job applications list failed: ' . $e->getMessage());
        http_response_code(500);
        echo json_encode(['success' => false, 'message' => 'Could not load applications.']);
    }
    exit;
}

if ($method === 'POST') {
    $raw  = file_get_contents('php://input');
    $json = json_decode($raw, true);
    $data = is_array($json) ? $json : $_POST;

    $action = guard_str($data['action'] ?? $_GET['action'] ?? '', 32);
    $id     = (int) ($data['id'] ?? 0);

    $find = $pdo->prepare(
        "SELECT a.id, a.name, a.email, a.status, a.resume_path, i.title AS job_title
         FROM job_application a LEFT JOIN internships i ON i.id = a.job_id WHERE a.id = :id"
    );
    $find->execute([':id' => $id]);
    $app = $id > 0 ? $find->fetch(PDO::FETCH_ASSOC) : false;
    if (in_array($action, ['status', 'delete'], true) && !$app) {
        http_response_code(404);
        echo json_encode(['success' => false, 'message' => 'Application not found.']);
        exit;
    }

    if ($action === 'status' && $id > 0) {
        $status = trim((string) ($data['status'] ?? ''));
        if (!in_array($status, APPLICATION_STATUSES, true)) {
            http_response_code(422);
            echo json_encode(['success' => false, 'message' => 'Unknown status.']);
            exit;
        }
        try {
            $stmt = $pdo->prepare("UPDATE job_application SET status = :s WHERE id = :id");
            $stmt->execute([':s' => $status, ':id' => $id]);
            guard_log($pdo, $user, 'job_application.status', [
                'category' => 'admin',
                'target'   => ['job_application', $id],
                'summary'  => 'Application #' . $id . ' (' . $app['name'] . ', ' . ($app['job_title'] ?? 'role') . ') moved from ' . $app['status'] . ' to ' . $status,
                'meta'     => ['from' => $app['status'], 'to' => $status],
            ]);
            echo json_encode(['success' => true, 'message' => 'Moved to ' . $status . '.']);
        } catch (Throwable $e) {
            error_log('[spectranox] application status failed: ' . $e->getMessage());
            http_response_code(500);
            echo json_encode(['success' => false, 'message' => 'Failed to update.']);
        }
        exit;
    }

    if ($action === 'delete' && $id > 0) {
        try {
            $path = (string) ($app['resume_path'] ?? '');

            $stmt = $pdo->prepare("DELETE FROM job_application WHERE id = :id");
            $stmt->execute([':id' => $id]);

            /* Only ever unlink inside the resumes directory, and only after
               resolving the path, so a tampered row cannot reach elsewhere. */
            if ($path !== '') {
                guard_unlink_within($path, __DIR__ . '/uploads');
            }

            guard_log($pdo, $user, 'job_application.delete', [
                'category' => 'admin', 'level' => 'notice',
                'target'   => ['job_application', $id],
                'summary'  => 'Deleted application #' . $id . ' (' . $app['name'] . ', ' . $app['email'] . ') and its resume',
            ]);
            echo json_encode(['success' => true, 'message' => 'Application deleted.']);
        } catch (Throwable $e) {
            error_log('[spectranox] application delete failed: ' . $e->getMessage());
            http_response_code(500);
            echo json_encode(['success' => false, 'message' => 'Failed to delete.']);
        }
        exit;
    }

    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Invalid action']);
    exit;
}

http_response_code(405);
echo json_encode(['success' => false, 'message' => 'Method not allowed.']);
