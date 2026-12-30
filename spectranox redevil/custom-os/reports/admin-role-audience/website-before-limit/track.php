<?php
/**
 * Spectranox — analytics collector.
 *
 * Public by design: it is called by every visitor on every page. What keeps
 * it safe is that it only ever writes, never reads back, and everything it
 * accepts is length-capped and type-checked.
 *
 * POST { visitor, session, type, path, ... }
 *   type: pageview | leave | click | conversion
 *
 * Geolocation is resolved server-side from the IP on the first hit of a
 * session, so the browser is never asked for permission and no third-party
 * script runs on the page.
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['POST']);

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    guard_fail(405, 'Method not allowed.');
}

$pdo  = require __DIR__ . '/connection.php';
$body = guard_body();

$uuid = static fn ($v) => preg_match('/^[a-f0-9-]{36}$/i', (string) $v) ? (string) $v : '';

$visitor = $uuid($body['visitor'] ?? '');
$session = $uuid($body['session'] ?? '');
$type    = guard_str($body['type'] ?? '', 32);

if ($visitor === '' || $session === '' || !in_array($type, ['pageview', 'leave', 'click', 'conversion', 'error'], true)) {
    guard_fail(400, 'Bad payload.');
}

// A page can fire a leave beacon plus a click on every tap; this caps a runaway loop.
guard_rate_limit($pdo, 'track', 400, 60);

$path  = guard_str($body['path'] ?? '/', 500);

/* The portal and the sign-in pages are not website traffic (staff and
   clients working there inflated visitors, pageviews and bounce). Nothing is
   stored for them; answered 200 so a beacon from an old cached page does not
   retry or log an error. Components/Analytics.jsx skips them too. */
if (preg_match('#^/*(portal|os|login|signup|forgot-password|reset-password|messaging)(/|$|\?|\#)#i', $path)) {
    guard_ok(['ignored' => true]);
}
if ($type === 'error') {
    guard_rate_limit($pdo, 'track-error', 20, 300);
}
$title = guard_str($body['title'] ?? '', 255);
$label = guard_str($body['label'] ?? '', 255);
$detail = guard_str($body['detail'] ?? '', 500);
$secs  = isset($body['seconds']) ? max(0, min(86400, (int) $body['seconds'])) : null;
$scroll = isset($body['scroll']) ? max(0, min(100, (int) $body['scroll'])) : null;

/** Client IP. Proxy headers are believed only from a configured trusted
    proxy (guard_client_ip, 2026-12-11); they used to be trusted blindly. */
function client_ip(): string
{
    $ip = guard_client_ip();
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '';
}

/** Coarse device / browser / OS from the user agent. */
function parse_ua(string $ua): array
{
    $device = preg_match('/Mobile|Android|iPhone|iPod/i', $ua)
        ? 'mobile'
        : (preg_match('/iPad|Tablet/i', $ua) ? 'tablet' : 'desktop');

    $browser = 'Other';
    foreach ([
        'Edg' => 'Edge', 'OPR' => 'Opera', 'Chrome' => 'Chrome',
        'Firefox' => 'Firefox', 'Safari' => 'Safari',
    ] as $needle => $name) {
        if (stripos($ua, $needle) !== false) { $browser = $name; break; }
    }

    $os = 'Other';
    foreach ([
        'Windows' => 'Windows', 'Mac OS' => 'macOS', 'Android' => 'Android',
        'iPhone' => 'iOS', 'iPad' => 'iOS', 'Linux' => 'Linux',
    ] as $needle => $name) {
        if (stripos($ua, $needle) !== false) { $os = $name; break; }
    }

    return [$device, $browser, $os];
}

/**
 * IP to city. Best effort and short-timeout: analytics must never be the
 * reason a page feels slow, so a failure here is simply left blank.
 */
function geo_for(string $ip): array
{
    if ($ip === '' || !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        return [null, null, null];
    }
    $ch = curl_init('http://ip-api.com/json/' . urlencode($ip) . '?fields=status,country,regionName,city');
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 2, CURLOPT_CONNECTTIMEOUT => 2]);
    $out = curl_exec($ch);
    curl_close($ch);
    $d = is_string($out) ? json_decode($out, true) : null;
    if (!is_array($d) || ($d['status'] ?? '') !== 'success') {
        return [null, null, null];
    }
    return [$d['country'] ?? null, $d['regionName'] ?? null, $d['city'] ?? null];
}

try {
    $now = date('Y-m-d H:i:s');

    // ---- visitor ----
    $pdo->prepare(
        "INSERT INTO analytics_visitor (visitor_key, last_seen, first_referrer, first_landing)
         VALUES (:v, :now, :ref, :land)
         ON DUPLICATE KEY UPDATE last_seen = :now2"
    )->execute([
        ':v' => $visitor, ':now' => $now, ':now2' => $now,
        ':ref' => guard_str($body['referrer'] ?? '', 500) ?: null,
        ':land' => $path,
    ]);

    // ---- session ----
    $st = $pdo->prepare("SELECT id, pageviews FROM analytics_session WHERE session_key = :s LIMIT 1");
    $st->execute([':s' => $session]);
    $existing = $st->fetch(PDO::FETCH_ASSOC);

    if (!$existing) {
        $ua = mb_substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 400);
        [$device, $browser, $os] = parse_ua($ua);
        $ip = client_ip();
        [$country, $region, $city] = geo_for($ip);

        /* INSERT IGNORE: a page's first two events (pageview + leave, or two
           tabs) often arrive together; both find no session and both insert.
           The loser used to fail on uniq_session and drop its event. Now it
           is a no-op and the event below is still recorded. (2026-12-11) */
        $ins = $pdo->prepare(
            "INSERT IGNORE INTO analytics_session
                (session_key, visitor_key, last_activity, landing_path, referrer,
                 utm_source, utm_medium, utm_campaign, ip, country, region, city,
                 user_agent, device, browser, os, screen_w, screen_h, language, timezone)
             VALUES (:s,:v,:now,:land,:ref,:us,:um,:uc,:ip,:co,:re,:ci,:ua,:dv,:br,:os,:sw,:sh,:la,:tz)"
        );
        $ins->execute([
            ':s' => $session, ':v' => $visitor, ':now' => $now, ':land' => $path,
            ':ref' => guard_str($body['referrer'] ?? '', 500) ?: null,
            ':us' => guard_str($body['utm_source'] ?? '', 120) ?: null,
            ':um' => guard_str($body['utm_medium'] ?? '', 120) ?: null,
            ':uc' => guard_str($body['utm_campaign'] ?? '', 120) ?: null,
            ':ip' => $ip ?: null, ':co' => $country, ':re' => $region, ':ci' => $city,
            ':ua' => $ua, ':dv' => $device, ':br' => $browser, ':os' => $os,
            ':sw' => isset($body['sw']) ? (int) $body['sw'] : null,
            ':sh' => isset($body['sh']) ? (int) $body['sh'] : null,
            ':la' => guard_str($body['lang'] ?? '', 24) ?: null,
            ':tz' => guard_str($body['tz'] ?? '', 64) ?: null,
        ]);
        if ($ins->rowCount() === 1) {
            $pdo->prepare("UPDATE analytics_visitor SET sessions_count = sessions_count + 1 WHERE visitor_key = :v")
                ->execute([':v' => $visitor]);
        }
    }

    // ---- event ----
    $pdo->prepare(
        "INSERT INTO analytics_event
            (session_key, visitor_key, type, path, page_title, label, detail, seconds_on_page, scroll_depth)
         VALUES (:s,:v,:t,:p,:ti,:la,:de,:se,:sc)"
    )->execute([
        ':s' => $session, ':v' => $visitor, ':t' => $type, ':p' => $path,
        ':ti' => $title ?: null, ':la' => $label ?: null, ':de' => $detail ?: null,
        ':se' => $secs, ':sc' => $scroll,
    ]);

    // ---- rollups, so the dashboard never has to aggregate the event table ----
    $sql = "UPDATE analytics_session
               SET last_activity = :now,
                   events_count = events_count + 1,
                   exit_path = :p,
                   duration_seconds = GREATEST(duration_seconds, TIMESTAMPDIFF(SECOND, started_at, :now2))";
    if ($type === 'pageview') {
        /* A visit stops being a bounce at the second page, not at the second
           event: a click on the landing page is still a single-page visit. */
        $sql .= ", pageviews = pageviews + 1, is_bounce = IF(pageviews + 1 > 1, 0, is_bounce)";
    }
    if ($type === 'conversion') {
        $sql .= ", converted = 1, is_bounce = 0";
    }
    $sql .= " WHERE session_key = :s";

    $pdo->prepare($sql)->execute([':now' => $now, ':now2' => $now, ':p' => $path, ':s' => $session]);

    guard_ok();
} catch (Throwable $e) {
    /* Analytics must never break a page. The client ignores the body anyway,
       so a failure is logged and reported as success. */
    error_log('[spectranox] track failed: ' . $e->getMessage());
    guard_ok();
}
