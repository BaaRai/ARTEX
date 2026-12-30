<?php
declare(strict_types=1);

/* The update files of Spectranox Security OS, served as files.

   GET /api/os-updates.php/<channel>/latest.json
   GET /api/os-updates.php/<channel>/spectranox-1.1.0.tar.zst  (and its .sig)

   The files themselves are uploaded to <web root>/securityos/updates/<channel>/.
   Why a script: a missing file must answer 404 (the web server answers every
   unknown address with the website's own page and status 200), and latest.json
   must never be kept by the CDN (static files are kept for a year). Both are
   true here whether or not the host obeys .htaccess.

   Nothing here is secret or trusted: machines install a bundle only when the
   vendor's signature on it is right. */

header('X-Content-Type-Options: nosniff');
header('X-Robots-Tag: noindex');

function osu_none(int $status, string $text): never
{
    http_response_code($status);
    header('Content-Type: text/plain; charset=utf-8');
    header('Cache-Control: no-store');
    echo $text, "\n";
    exit;
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if ($method !== 'GET' && $method !== 'HEAD') {
    header('Allow: GET, HEAD');
    osu_none(405, 'Method not allowed.');
}

$want = (string) ($_SERVER['PATH_INFO'] ?? '');
if ($want === '') {
    $want = '/' . (is_string($_GET['file'] ?? null) ? $_GET['file'] : '');
}
// Exactly one folder and one of the three kinds of file; no dot-files, no "..".
if (!preg_match('#^/([A-Za-z0-9][A-Za-z0-9_-]{0,30})/(latest\.json|spectranox-[0-9]+(?:\.[0-9]+){0,3}\.tar\.zst(?:\.sig)?)$#D', $want, $m)) {
    osu_none(404, 'No such update file.');
}
$path = dirname(__DIR__) . "/securityos/updates/{$m[1]}/{$m[2]}";
if (!is_file($path) || is_link($path) || !is_readable($path)) {
    osu_none(404, 'No update has been published here yet.');
}

$latest = $m[2] === 'latest.json';
header('Content-Type: ' . ($latest ? 'application/json; charset=utf-8' : 'application/octet-stream'));
header('Cache-Control: ' . ($latest ? 'no-store' : 'public, max-age=3600'));
header('Content-Length: ' . filesize($path));
if ($method === 'HEAD') {
    exit;
}
while (ob_get_level() > 0) {
    ob_end_clean();
}
set_time_limit(0);
readfile($path);
