<?php
/**
 * Spectranox — activity and security log (admins only). 2026-12-11.
 *
 * GET                       the log, newest first. Filters: category, level,
 *                           q (searches action, summary, email, IP, target),
 *                           user_id, from, to (YYYY-MM-DD), page, per_page.
 *                           Also returns a summary (today, failed sign-ins,
 *                           security warnings, top addresses) and facets.
 * GET ?export=csv           the same filtered rows as a CSV file (max 10,000).
 * GET ?feed=site            live website activity: the latest page views and
 *                           clicks from the analytics tables, with place and
 *                           device. Optional since_id for polling.
 * POST action=purge         super_admin only: delete entries older than
 *                           `days` (at least 180). The purge itself is logged.
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['GET', 'POST']);

$pdo  = require __DIR__ . '/connection.php';
$user = guard_require_privilege($pdo, 'activity');

const AL_CATEGORIES = ['auth', 'security', 'admin', 'content', 'client', 'lead', 'project', 'settings'];
const AL_LEVELS     = ['info', 'notice', 'warning', 'critical'];

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

/* ------------------------------------------------------------------ POST */
if ($method === 'POST') {
    $body   = guard_body();
    $action = guard_str($body['action'] ?? '', 32);
    if ($action !== 'purge') {
        guard_fail(400, 'Unknown action.');
    }
    if (($user['role'] ?? '') !== 'super_admin') {
        guard_log($pdo, $user, 'activity_log.purge_denied', ['category' => 'security', 'level' => 'warning', 'summary' => 'Tried to purge the activity log without super admin rights']);
        guard_fail(403, 'Only a super admin can clear old log entries.');
    }
    $days = (int) ($body['days'] ?? 0);
    if ($days < 180) {
        guard_fail(400, 'Entries must be kept for at least 180 days.');
    }
    try {
        $st = $pdo->prepare("DELETE FROM activity_log WHERE created_at < (NOW() - INTERVAL :d DAY)");
        $st->bindValue(':d', $days, PDO::PARAM_INT);
        $st->execute();
        $removed = $st->rowCount();
    } catch (Throwable $e) {
        guard_fail(500, 'Could not clear old entries.', $e);
    }
    guard_log($pdo, $user, 'activity_log.purge', [
        'category' => 'settings',
        'level'    => 'notice',
        'summary'  => "Cleared $removed log entries older than $days days",
        'meta'     => ['days' => $days, 'removed' => $removed],
    ]);
    guard_ok(['removed' => $removed]);
}

if ($method !== 'GET') {
    guard_fail(405, 'Method not allowed.');
}

/* ------------------------------------------------------------ site feed */
if (($_GET['feed'] ?? '') === 'site') {
    $since = max(0, (int) ($_GET['since_id'] ?? 0));
    $limit = min(100, max(10, (int) ($_GET['limit'] ?? 50)));
    try {
        $st = $pdo->prepare(
            "SELECT e.id, e.created_at, e.type, e.path, e.page_title, e.label, e.detail,
                    e.seconds_on_page, e.scroll_depth, e.session_key,
                    s.country, s.city, s.device, s.browser, s.os, s.referrer, s.utm_source
             FROM analytics_event e
             LEFT JOIN analytics_session s ON s.session_key = e.session_key
             WHERE e.id > :since
             ORDER BY e.id DESC
             LIMIT :lim"
        );
        $st->bindValue(':since', $since, PDO::PARAM_INT);
        $st->bindValue(':lim', $limit, PDO::PARAM_INT);
        $st->execute();
        $events = $st->fetchAll(PDO::FETCH_ASSOC);

        $live = (int) $pdo->query(
            "SELECT COUNT(*) FROM analytics_session WHERE last_activity > (NOW() - INTERVAL 5 MINUTE)"
        )->fetchColumn();
        $today = $pdo->query(
            "SELECT COUNT(*) AS sessions, COALESCE(SUM(pageviews),0) AS pageviews,
                    COUNT(DISTINCT visitor_key) AS visitors
             FROM analytics_session WHERE started_at >= CURDATE()"
        )->fetch(PDO::FETCH_ASSOC);
    } catch (Throwable $e) {
        guard_fail(500, 'Could not load website activity.', $e);
    }
    guard_ok([
        'events' => $events,
        'live'   => $live,
        'today'  => [
            'sessions'  => (int) ($today['sessions'] ?? 0),
            'pageviews' => (int) ($today['pageviews'] ?? 0),
            'visitors'  => (int) ($today['visitors'] ?? 0),
        ],
    ]);
}

/* -------------------------------------------------------------- filters */
$where  = [];
$params = [];

$category = guard_str($_GET['category'] ?? '', 24);
if ($category !== '' && in_array($category, AL_CATEGORIES, true)) {
    $where[] = 'category = :category';
    $params[':category'] = $category;
}
$level = guard_str($_GET['level'] ?? '', 12);
if ($level !== '' && in_array($level, AL_LEVELS, true)) {
    $where[] = 'level = :level';
    $params[':level'] = $level;
} elseif ($level === 'warnings') {
    $where[] = "level IN ('warning','critical')";
}
$uid = (int) ($_GET['user_id'] ?? 0);
if ($uid > 0) {
    $where[] = 'user_id = :uid';
    $params[':uid'] = $uid;
}
$from = guard_str($_GET['from'] ?? '', 10);
if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $from)) {
    $where[] = 'created_at >= :from';
    $params[':from'] = $from . ' 00:00:00';
}
$to = guard_str($_GET['to'] ?? '', 10);
if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $to)) {
    $where[] = 'created_at <= :to';
    $params[':to'] = $to . ' 23:59:59';
}
$q = guard_str($_GET['q'] ?? '', 120);
if ($q !== '') {
    $like = '%' . addcslashes($q, '%_\\') . '%';
    $where[] = '(action LIKE :q1 OR summary LIKE :q2 OR user_email LIKE :q3 OR ip LIKE :q4 OR target_id LIKE :q5 OR target_type LIKE :q6)';
    foreach (['q1', 'q2', 'q3', 'q4', 'q5', 'q6'] as $k) {
        $params[':' . $k] = $like;
    }
}
$sqlWhere = $where ? ('WHERE ' . implode(' AND ', $where)) : '';

$cols = 'id, created_at, level, category, action, user_id, user_email, user_role,
         target_type, target_id, summary, meta, ip, user_agent, endpoint';

/* ---------------------------------------------------------------- export */
if (($_GET['export'] ?? '') === 'csv') {
    try {
        $st = $pdo->prepare("SELECT $cols FROM activity_log $sqlWhere ORDER BY id DESC LIMIT 10000");
        $st->execute($params);
    } catch (Throwable $e) {
        guard_fail(500, 'Could not export the log.', $e);
    }
    guard_log($pdo, $user, 'activity_log.export', [
        'category' => 'security',
        'level'    => 'notice',
        'summary'  => 'Downloaded the activity log as CSV',
        'meta'     => array_filter(['category' => $category, 'level' => $level, 'q' => $q, 'from' => $from, 'to' => $to]),
    ]);
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="spectranox-activity-' . date('Y-m-d-His') . '.csv"');
    header('Cache-Control: no-store');
    $out = fopen('php://output', 'w');
    fwrite($out, "\xEF\xBB\xBF"); // Excel reads UTF-8 with a BOM
    fputcsv($out, ['id', 'time', 'level', 'category', 'action', 'user_id', 'email', 'role', 'target_type', 'target_id', 'summary', 'details', 'ip', 'user_agent', 'endpoint']);
    while ($r = $st->fetch(PDO::FETCH_NUM)) {
        // Stop spreadsheet formula injection: a cell starting with = + - @ is text.
        foreach ($r as &$cell) {
            if (is_string($cell) && $cell !== '' && strpbrk($cell[0], "=+-@\t\r") !== false) {
                $cell = "'" . $cell;
            }
        }
        unset($cell);
        fputcsv($out, $r);
    }
    fclose($out);
    exit;
}

/* ------------------------------------------------------------------ list */
$perPage = min(200, max(10, (int) ($_GET['per_page'] ?? 50)));
$page    = max(1, (int) ($_GET['page'] ?? 1));
$offset  = ($page - 1) * $perPage;

try {
    $st = $pdo->prepare("SELECT COUNT(*) FROM activity_log $sqlWhere");
    $st->execute($params);
    $total = (int) $st->fetchColumn();

    $st = $pdo->prepare("SELECT $cols FROM activity_log $sqlWhere ORDER BY id DESC LIMIT :lim OFFSET :off");
    foreach ($params as $k => $v) {
        $st->bindValue($k, $v);
    }
    $st->bindValue(':lim', $perPage, PDO::PARAM_INT);
    $st->bindValue(':off', $offset, PDO::PARAM_INT);
    $st->execute();
    $items = $st->fetchAll(PDO::FETCH_ASSOC);
    foreach ($items as &$it) {
        $it['meta'] = $it['meta'] !== null ? json_decode((string) $it['meta'], true) : null;
    }
    unset($it);

    $summary = $pdo->query(
        "SELECT
            SUM(created_at >= CURDATE()) AS today,
            SUM(action = 'login.success' AND created_at >= (NOW() - INTERVAL 1 DAY)) AS logins_24h,
            SUM(action = 'login.failed' AND created_at >= (NOW() - INTERVAL 1 DAY)) AS failed_logins_24h,
            SUM(level IN ('warning','critical') AND created_at >= (NOW() - INTERVAL 1 DAY)) AS warnings_24h,
            SUM(category IN ('admin','content','settings','project') AND created_at >= (NOW() - INTERVAL 7 DAY)) AS admin_changes_7d
         FROM activity_log"
    )->fetch(PDO::FETCH_ASSOC) ?: [];

    $topIps = $pdo->query(
        "SELECT ip, COUNT(*) AS n, MAX(created_at) AS last_at
         FROM activity_log
         WHERE level IN ('warning','critical') AND created_at >= (NOW() - INTERVAL 7 DAY) AND ip IS NOT NULL AND ip <> ''
         GROUP BY ip ORDER BY n DESC LIMIT 5"
    )->fetchAll(PDO::FETCH_ASSOC);

    $facets = $pdo->query(
        "SELECT category, COUNT(*) AS n FROM activity_log
         WHERE created_at >= (NOW() - INTERVAL 30 DAY) GROUP BY category"
    )->fetchAll(PDO::FETCH_KEY_PAIR);

    $daily = $pdo->query(
        "SELECT DATE(created_at) AS d, COUNT(*) AS n,
                SUM(level IN ('warning','critical')) AS warnings
         FROM activity_log WHERE created_at >= (CURDATE() - INTERVAL 13 DAY)
         GROUP BY DATE(created_at) ORDER BY d"
    )->fetchAll(PDO::FETCH_ASSOC);
} catch (Throwable $e) {
    guard_fail(500, 'Could not load the activity log.', $e);
}

guard_ok([
    'items'    => $items,
    'total'    => $total,
    'page'     => $page,
    'per_page' => $perPage,
    'summary'  => array_map('intval', $summary),
    'top_ips'  => $topIps,
    'facets'   => array_map('intval', $facets ?: []),
    'daily'    => $daily,
    'categories' => AL_CATEGORIES,
    'levels'     => AL_LEVELS,
]);
