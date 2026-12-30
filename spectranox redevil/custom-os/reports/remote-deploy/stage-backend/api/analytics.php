<?php
/**
 * Spectranox — analytics read API and public site settings.
 *
 * GET  ?public=1            the settings the site itself needs (no auth)
 * GET  ?days=30             the dashboard (admin only)
 * GET  ?session=<key>       one visitor journey, event by event (admin only)
 * POST action=save_settings the WhatsApp number and greeting (admin only)
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['GET', 'POST']);

$pdo = require __DIR__ . '/connection.php';

function settings(PDO $pdo): array
{
    $out = [];
    foreach ($pdo->query("SELECT setting_key, setting_value FROM site_setting") as $r) {
        $out[$r['setting_key']] = $r['setting_value'];
    }
    return $out;
}

/* The floating button needs the number on every page, so this slice is open.
   It exposes nothing but the contact details already printed on the site. */
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'GET' && isset($_GET['public'])) {
    $s = settings($pdo);
    guard_ok([
        'whatsapp' => [
            'number'   => $s['whatsapp_number'] ?? '',
            'enabled'  => ($s['whatsapp_enabled'] ?? '1') === '1',
            'greeting' => $s['whatsapp_greeting'] ?? '',
        ],
    ]);
}

$user = guard_require_privilege($pdo, 'analytics');

// ------------------------------------------------------------------ POST ---
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $body = guard_body();
    if (guard_str($body['action'] ?? '', 32) !== 'save_settings') {
        guard_fail(400, 'Unknown action.');
    }

    // Stored as digits only: wa.me rejects spaces, plus signs and brackets.
    $number = preg_replace('/\D/', '', guard_str($body['whatsapp_number'] ?? '', 40));
    if (strlen((string) $number) < 8 || strlen((string) $number) > 15) {
        guard_fail(422, 'Enter the number with its country code, digits only.');
    }

    $before = settings($pdo);
    $st = $pdo->prepare(
        "INSERT INTO site_setting (setting_key, setting_value, updated_by) VALUES (:k, :v, :u)
         ON DUPLICATE KEY UPDATE setting_value = :v2, updated_by = :u2"
    );
    foreach ([
        'whatsapp_number'   => $number,
        'whatsapp_greeting' => guard_str($body['whatsapp_greeting'] ?? '', 300),
        'whatsapp_enabled'  => !empty($body['whatsapp_enabled']) ? '1' : '0',
    ] as $k => $v) {
        $st->execute([':k' => $k, ':v' => $v, ':u' => $user['email'], ':v2' => $v, ':u2' => $user['email']]);
    }

    $after   = settings($pdo);
    $changed = [];
    foreach (['whatsapp_number', 'whatsapp_greeting', 'whatsapp_enabled'] as $k) {
        if (($before[$k] ?? null) !== ($after[$k] ?? null)) {
            $changed[$k] = ['from' => $before[$k] ?? null, 'to' => $after[$k] ?? null];
        }
    }
    guard_log($pdo, $user, 'settings.whatsapp', [
        'category' => 'settings',
        'target'   => ['site_setting', 'whatsapp'],
        'summary'  => $changed ? 'Changed WhatsApp button settings (' . implode(', ', array_keys($changed)) . ')' : 'Saved WhatsApp button settings (no change)',
        'meta'     => ['changes' => $changed],
    ]);
    guard_ok(['message' => 'Settings saved.', 'settings' => $after]);
}

// ------------------------------------------------------------------- GET ---
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
    guard_fail(405, 'Method not allowed.');
}
try {
    // One journey, for reading a single visitor's path through the site.
    if (isset($_GET['session'])) {
        $key = guard_str($_GET['session'], 40);
        $s = $pdo->prepare("SELECT * FROM analytics_session WHERE session_key = :k LIMIT 1");
        $s->execute([':k' => $key]);
        $sess = $s->fetch(PDO::FETCH_ASSOC);
        if (!$sess) {
            guard_fail(404, 'Session not found.');
        }
        $e = $pdo->prepare(
            "SELECT type, path, page_title, label, detail, seconds_on_page, scroll_depth, created_at
             FROM analytics_event WHERE session_key = :k ORDER BY created_at ASC, id ASC LIMIT 500"
        );
        $e->execute([':k' => $key]);
        guard_ok(['session' => $sess, 'events' => $e->fetchAll(PDO::FETCH_ASSOC)]);
    }

    $days = max(1, min(365, (int) ($_GET['days'] ?? 30)));
    $since = date('Y-m-d H:i:s', strtotime("-$days days"));

    $one = function (string $sql, array $p = []) use ($pdo) {
        $st = $pdo->prepare($sql);
        $st->execute($p);
        return $st->fetch(PDO::FETCH_ASSOC) ?: [];
    };
    $all = function (string $sql, array $p = []) use ($pdo) {
        $st = $pdo->prepare($sql);
        $st->execute($p);
        return $st->fetchAll(PDO::FETCH_ASSOC);
    };

    $totals = $one(
        "SELECT COUNT(*) sessions,
                COUNT(DISTINCT visitor_key) visitors,
                COALESCE(SUM(pageviews),0) pageviews,
                COALESCE(ROUND(AVG(duration_seconds)),0) avg_duration,
                COALESCE(ROUND(100 * SUM(is_bounce) / NULLIF(COUNT(*),0)),0) bounce_rate,
                COALESCE(SUM(converted),0) conversions
         FROM analytics_session WHERE started_at >= :s",
        [':s' => $since]
    );

    guard_ok([
        'days'   => $days,
        'totals' => $totals,

        'by_day' => $all(
            "SELECT DATE(started_at) d, COUNT(*) sessions, COUNT(DISTINCT visitor_key) visitors,
                    COALESCE(SUM(pageviews),0) pageviews
             FROM analytics_session WHERE started_at >= :s GROUP BY DATE(started_at) ORDER BY d ASC",
            [':s' => $since]
        ),

        /* Average time is taken from leave events, which carry a measured
           duration. Averaging over pageviews would count every page a visitor
           opened and abandoned as zero seconds. */
        'top_pages' => $all(
            "SELECT path,
                    COUNT(*) views,
                    COALESCE(ROUND(AVG(NULLIF(seconds_on_page,0))),0) avg_seconds
             FROM analytics_event
             WHERE created_at >= :s AND type IN ('pageview','leave')
             GROUP BY path ORDER BY views DESC LIMIT 20",
            [':s' => $since]
        ),

        'clicks' => $all(
            "SELECT label, COUNT(*) clicks
             FROM analytics_event
             WHERE created_at >= :s AND type = 'click' AND label IS NOT NULL
             GROUP BY label ORDER BY clicks DESC LIMIT 20",
            [':s' => $since]
        ),

        'locations' => $all(
            "SELECT COALESCE(country,'Unknown') country, COALESCE(city,'') city, COUNT(*) sessions
             FROM analytics_session WHERE started_at >= :s
             GROUP BY country, city ORDER BY sessions DESC LIMIT 20",
            [':s' => $since]
        ),

        'devices' => $all(
            "SELECT COALESCE(device,'unknown') device, COUNT(*) sessions
             FROM analytics_session WHERE started_at >= :s GROUP BY device ORDER BY sessions DESC",
            [':s' => $since]
        ),

        'browsers' => $all(
            "SELECT COALESCE(browser,'Other') browser, COUNT(*) sessions
             FROM analytics_session WHERE started_at >= :s GROUP BY browser ORDER BY sessions DESC LIMIT 8",
            [':s' => $since]
        ),

        'referrers' => $all(
            "SELECT CASE WHEN referrer IS NULL OR referrer = '' THEN 'Direct' ELSE referrer END source,
                    COUNT(*) sessions
             FROM analytics_session WHERE started_at >= :s GROUP BY source ORDER BY sessions DESC LIMIT 12",
            [':s' => $since]
        ),

        /* The list an admin actually acts on: recent visits, most engaged
           first, with enough detail to decide whether to follow up. */
        'recent' => $all(
            "SELECT session_key, visitor_key, started_at, duration_seconds, pageviews,
                    landing_path, exit_path, country, city, device, browser, referrer, converted
             FROM analytics_session WHERE started_at >= :s
             ORDER BY started_at DESC LIMIT 50",
            [':s' => $since]
        ),

        'settings' => settings($pdo),
    ]);
} catch (Throwable $e) {
    guard_fail(500, 'Could not load analytics.', $e);
}
