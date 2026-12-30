<?php
/**
 * About-page blocks: team, hero polaroids, outings.
 *
 * This used to be a bare proxy. Every request to it made a blocking
 * file_get_contents to a completely different company's API
 * (skillsuprise.com/api/v2/public/page-blocks.php) and echoed whatever came
 * back. Three problems with that, all of which show up on any domain:
 *
 *   - the About page had a hard runtime dependency on someone else's server.
 *     If that host was slow, this endpoint was slow; if it was down or the
 *     endpoint moved, the team section rendered empty and said "Team profiles
 *     are being updated".
 *   - the images it returned were hosted on that company's CDN, so the
 *     photographs on a Spectranox page were served from a domain belonging to
 *     a different brand.
 *   - nothing was ever cached, so the cost was paid on every single view.
 *
 * The content now lives here, in data/about-blocks.json, with the images
 * downloaded into uploads/about/. That snapshot is what gets served, so the
 * page is self-contained and works on any host with no third party involved.
 *
 * The remote is still consulted, but only as a background refresh: once the
 * snapshot is older than REFRESH_AFTER it is re-fetched, and the result is
 * only written if it parses as JSON and actually contains team entries. A
 * failed or malformed refresh leaves the last good snapshot in place. The
 * visitor does not wait for it, except when there is no snapshot at all.
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['GET']);

const SNAPSHOT       = __DIR__ . '/data/about-blocks.json';
const REMOTE         = 'https://www.skillsuprise.com/api/v2/public/page-blocks.php?page=about';
const REFRESH_AFTER  = 86400; // seconds
const REMOTE_TIMEOUT = 6;     // seconds
const IMAGE_MAP      = __DIR__ . '/data/about-blocks.map.json';

/* The remote hands out signed CDN links (?token=…&expires=…) that die within
   about 30 minutes, and the CDN refuses even the bare URL, so a stored remote
   URL is a broken image soon after. Every image is matched by its address
   without the query string against data/about-blocks.map.json (bare URL ->
   our own copy in uploads/about/), at refresh time and again when serving,
   so an old snapshot with expired links still shows our local photographs.
   (2026-12-11) */
function about_bare_url(string $url): string
{
    return preg_replace('/[?#].*$/', '', $url);
}

function about_image_map(): array
{
    static $map = null;
    if ($map === null) {
        $map = is_file(IMAGE_MAP) ? (json_decode((string) file_get_contents(IMAGE_MAP), true) ?: []) : [];
    }
    return $map;
}

function about_apply_map(array &$data): void
{
    $map = about_image_map();
    array_walk_recursive($data, static function (&$v) use ($map) {
        if (!is_string($v) || !preg_match('#^https?://#i', $v)) {
            return;
        }
        $local = $map[about_bare_url($v)] ?? null;
        if (is_string($local) && is_file(__DIR__ . '/' . $local)) {
            $v = $local;
        }
    });
}

/**
 * Only accept a refresh that is at least as complete as what we already have.
 * A 200 response carrying an error page, or an empty team list, would
 * otherwise quietly replace real content with nothing.
 */
function about_usable(?array $data): bool
{
    return is_array($data)
        && !empty($data['sections']['team'])
        && is_array($data['sections']['team']);
}

$snapshot = null;
if (is_file(SNAPSHOT)) {
    $snapshot = json_decode((string) file_get_contents(SNAPSHOT), true);
}

$stale = !is_file(SNAPSHOT) || (time() - (int) @filemtime(SNAPSHOT)) > REFRESH_AFTER;

header('Content-Type: application/json; charset=utf-8');

/* Whoever asks gets the saved copy at once. The refresh runs after the answer
   has gone out, and the copy is marked as fresh first, so one visitor a day
   starts it and nobody waits for the other server. (2026-12-23) */
$sent = false;
if (about_usable($snapshot)) {
    if ($stale) {
        @touch(SNAPSHOT);
        ignore_user_abort(true);
    }
    $answer = $snapshot;
    about_apply_map($answer);
    echo json_encode($answer, JSON_UNESCAPED_SLASHES);
    if (!$stale) {
        exit;
    }
    $sent = true;
    if (function_exists('fastcgi_finish_request')) {
        fastcgi_finish_request();
    } elseif (function_exists('litespeed_finish_request')) {
        litespeed_finish_request();
    }
}

if ($stale) {
    $ctx = stream_context_create(['http' => [
        'method'  => 'GET',
        'timeout' => REMOTE_TIMEOUT,
        'header'  => "User-Agent: Spectranox/1.0\r\n",
    ]]);
    $body = @file_get_contents(REMOTE, false, $ctx);
    $fresh = is_string($body) ? json_decode($body, true) : null;

    if (about_usable($fresh)) {
        about_apply_map($fresh);
        /* Images arrive as absolute URLs on the other company's CDN. Pull each
           one down once so the page serves its own photographs, and rewrite the
           reference to a path relative to this folder. Anything that cannot be
           fetched keeps its remote URL — a working remote image beats a broken
           local one. */
        $dir = __DIR__ . '/uploads/about';
        if (!is_dir($dir)) {
            @mkdir($dir, 0755, true);
        }
        $localise = static function (string $url) use ($dir, $ctx): string {
            if (!preg_match('#^https?://#i', $url)) {
                return $url;
            }
            $ext = strtolower((string) pathinfo((string) parse_url($url, PHP_URL_PATH), PATHINFO_EXTENSION));
            if (!in_array($ext, ['jpg', 'jpeg', 'png', 'webp', 'gif', 'avif'], true)) {
                return $url;
            }
            // Named from the address without its expiring token, so a new
            // token for the same photograph is not a new file.
            $name = 'about_' . substr(sha1(about_bare_url($url)), 0, 16) . '.' . $ext;
            $dest = $dir . '/' . $name;
            if (!is_file($dest)) {
                /* The list comes from another server, so what it names is checked:
                   https, a public address, no detours, at most 8 MB, a real picture. */
                if (!str_starts_with(strtolower($url), 'https://') || guard_public_ips($url) === []) {
                    return $url;
                }
                $one = stream_context_create(['http' => ['method' => 'GET', 'timeout' => REMOTE_TIMEOUT, 'follow_location' => 0, 'header' => "User-Agent: Spectranox/1.0\r\n"]]);
                $bin = @file_get_contents($url, false, $one, 0, 8 * 1048576 + 1);
                if ($bin === false || strlen($bin) < 512 || strlen($bin) > 8 * 1048576
                    || !guard_mime_matches($ext, (string) (new finfo(FILEINFO_MIME_TYPE))->buffer($bin))) {
                    return $url;
                }
                @file_put_contents($dest, $bin);
            }
            return 'uploads/about/' . $name;
        };

        array_walk_recursive($fresh, static function (&$v) use ($localise) {
            if (is_string($v)) {
                $v = $localise($v);
            }
        });

        if (!is_dir(dirname(SNAPSHOT))) {
            @mkdir(dirname(SNAPSHOT), 0755, true);
        }
        if (@file_put_contents(SNAPSHOT, json_encode($fresh, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT)) !== false) {
            $snapshot = $fresh;
        }
    }
}

if ($sent) {
    exit;
}

if (about_usable($snapshot)) {
    about_apply_map($snapshot);
    echo json_encode($snapshot, JSON_UNESCAPED_SLASHES);
    exit;
}

http_response_code(200);
echo json_encode(['ok' => false, 'error' => 'About content is not available yet.']);
