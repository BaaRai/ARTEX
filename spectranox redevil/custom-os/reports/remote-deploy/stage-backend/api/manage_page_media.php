<?php
declare(strict_types=1);

/**
 * Static Page media CMS
 * ---------------------
 * Backs the "Page Media" tab of the Static Page (CMS) screen in the portal.
 *
 * Every image / video used by a public page is registered in `page_media`,
 * grouped page-wise then block-wise, so a super admin can preview, replace,
 * add and remove media per block without touching the React source.
 *
 * Actions
 *   GET  ?action=overrides                public — override map for the site
 *   GET  ?action=tree                     admin  — full page -> block -> media tree
 *   GET  ?action=stats                    admin  — counters for the CMS header
 *   POST  action=sync                     admin  — import page-media-manifest.json
 *   POST  action=localize                 admin  — pull remote media into uploads/cms
 *   POST  action=save                     admin  — replace / update one media item
 *   POST  action=add                      admin  — add new media to a block
 *   POST  action=delete                   admin  — remove (custom) / hide (scanned)
 *   POST  action=restore                  admin  — un-hide a scanned item
 */

// ----- Headers / CORS -----
require_once __DIR__ . '/_guard.php';
guard_cors(['GET', 'POST']);

function respond(int $code, bool $success, string $message, array $data = []): void
{
    http_response_code($code);
    echo json_encode(array_merge(['success' => $success, 'message' => $message], $data));
    exit;
}

const CMS_UPLOAD_REL = 'uploads/cms';
const CMS_MAX_BYTES  = 104857600; // 100 MB — videos live here too
const CMS_IMAGE_EXT  = ['png', 'jpg', 'jpeg', 'webp', 'gif', 'svg', 'avif', 'ico', 'bmp'];
const CMS_VIDEO_EXT  = ['mp4', 'webm', 'mov', 'ogv', 'm4v'];
/* What may be STORED (uploaded or downloaded). SVG is not among them since
   the 2026-12-11 security review: an SVG is a document that runs script on
   this origin, and a namespaced <s:script> slipped past every content check.
   CMS_IMAGE_EXT above still lists svg so existing SVG links (source assets,
   remote URLs) are classified as images. */
const CMS_STORE_EXT  = ['png', 'jpg', 'jpeg', 'webp', 'gif', 'avif', 'ico', 'bmp', 'mp4', 'webm', 'mov', 'ogv', 'm4v'];
const CMS_SVG_REFUSED = 'SVG files cannot be uploaded. Please use PNG, JPG or WebP instead (export the SVG as a PNG).';

function cms_upload_dir(): string
{
    $dir = __DIR__ . '/' . CMS_UPLOAD_REL . '/';
    if (!is_dir($dir)) {
        mkdir($dir, 0755, true);
    }
    return $dir;
}

function cms_is_remote(string $url): bool
{
    return (bool)preg_match('~^(https?:)?//~i', trim($url));
}

/**
 * Runtime match key — must stay identical to matchKeyFor() in
 * frontend/scripts/scan-page-media.mjs and frontend/src/cms/mediaOverrides.js.
 */
function cms_match_key(string $url): string
{
    $u = trim($url);
    if ($u === '') {
        return '';
    }
    if (cms_is_remote($u)) {
        return strtolower((string)preg_replace('~^https?:~i', '', $u));
    }
    $u = preg_split('/[?#]/', $u)[0];
    $parts = explode('/', $u);
    $base = strtolower(urldecode((string)end($parts)));
    return (string)preg_replace('/-[a-z0-9_-]{8}(\.[a-z0-9]+)$/i', '$1', $base);
}

function cms_ext(string $url): string
{
    $clean = preg_split('/[?#]/', $url)[0];
    $parts = explode('.', $clean);
    return count($parts) > 1 ? strtolower((string)end($parts)) : '';
}

function cms_type_for(string $url, string $fallback = 'image'): string
{
    $ext = cms_ext($url);
    if (in_array($ext, CMS_VIDEO_EXT, true)) return 'video';
    if (in_array($ext, CMS_IMAGE_EXT, true)) return 'image';
    return $fallback;
}

/** Turn a stored path into something the browser can request directly. */
function cms_public_url(?string $stored): ?string
{
    $s = trim((string)$stored);
    if ($s === '') return null;
    if (cms_is_remote($s)) return $s;
    return '/' . ltrim($s, '/');
}

/** True when every address the URL's host resolves to is a public one. */
function cms_public_host(string $url): bool
{
    $host = (string) parse_url($url, PHP_URL_HOST);
    $host = trim($host, '[]');
    if ($host === '') {
        return false;
    }
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        $ips = [$host];
    } else {
        $ips = [];
        foreach ((array) @dns_get_record($host, DNS_A | DNS_AAAA) as $r) {
            if (!empty($r['ip'])) { $ips[] = $r['ip']; }
            if (!empty($r['ipv6'])) { $ips[] = $r['ipv6']; }
        }
        if (!$ips) {
            $ips = array_filter((array) @gethostbynamel($host));
        }
    }
    if (!$ips) {
        return false;
    }
    foreach ($ips as $ip) {
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return false;
        }
    }
    return true;
}

function cms_safe_name(string $name): string
{
    $name = basename($name);
    $name = (string)preg_replace('/[^a-zA-Z0-9._-]+/', '_', $name);
    return substr($name, -120);
}

/**
 * Is this SVG free of anything that runs? An SVG is a document, not a
 * picture: opened from uploads/cms it executes its scripts on this origin,
 * which would let any admin account plant script that runs as a super admin.
 * Refused rather than cleaned: a logo has no need for any of these.
 */
function cms_svg_is_safe(string $content): bool
{
    $c = strtolower($content);
    foreach (['<script', 'javascript:', 'vbscript:', '<foreignobject', '<iframe', '<embed', '<object',
              '<!entity', 'data:text/html', 'href="http', "href='http", 'href="//', "href='//", '<set ', '<animate', 'href="data:', "href='data:"] as $needle) {
        if (str_contains($c, $needle)) {
            return false;
        }
    }
    // Event handler attributes: onload=, onclick=, ...
    return !preg_match('/\son[a-z]+\s*=/i', $content);
}

/** Does stored content match its media extension? (See guard_mime_matches.) */
function cms_content_ok(string $ext, string $path): bool
{
    if ($ext === 'svg') {
        return false; // never stored, whatever it contains (see CMS_STORE_EXT)
    }
    if (!class_exists('finfo')) {
        return true;
    }
    return guard_mime_matches($ext, (string) (new finfo(FILEINFO_MIME_TYPE))->file($path));
}

/** Store an uploaded file under uploads/cms and return its stored path. */
function cms_store_upload(array $file, string $prefix = 'cms'): array
{
    if (($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
        return ['ok' => false, 'message' => 'Upload failed (error code ' . ($file['error'] ?? '?') . ').'];
    }
    if (($file['size'] ?? 0) > CMS_MAX_BYTES) {
        return ['ok' => false, 'message' => 'File is larger than the 100 MB limit.'];
    }
    if (!is_uploaded_file((string) ($file['tmp_name'] ?? ''))) {
        return ['ok' => false, 'message' => 'Upload failed. Please try again.'];
    }
    $ext = cms_ext((string)$file['name']);
    if ($ext === 'svg' || $ext === 'svgz') {
        return ['ok' => false, 'message' => CMS_SVG_REFUSED];
    }
    if (!in_array($ext, CMS_STORE_EXT, true)) {
        return ['ok' => false, 'message' => 'Unsupported file type ".' . $ext . '".'];
    }
    if (!cms_content_ok($ext, (string) $file['tmp_name'])) {
        return ['ok' => false, 'message' => 'That file does not look like a real .' . $ext . ' file.'];
    }
    /* Stored under a generated name whose stem has no dots ("x.php.png"
       becomes "x_php.png"), the same rule as every other upload. */
    $fileName = guard_upload_name((string) $file['name'], CMS_STORE_EXT, $prefix . '_');
    if ($fileName === null) {
        return ['ok' => false, 'message' => 'Unsupported file type ".' . $ext . '".'];
    }
    $dest = cms_upload_dir() . $fileName;
    if (!move_uploaded_file($file['tmp_name'], $dest)) {
        return ['ok' => false, 'message' => 'Could not write the uploaded file to disk.'];
    }
    return [
        'ok'   => true,
        'path' => 'api/' . CMS_UPLOAD_REL . '/' . $fileName,
        'type' => in_array($ext, CMS_VIDEO_EXT, true) ? 'video' : 'image',
    ];
}

/**
 * Fingerprint of a remote URL, embedded in the name of its downloaded copy.
 * Lets a sync tell whether a stored local_url still belongs to its source URL.
 */
function cms_remote_key(string $url): string
{
    $url = trim($url);
    if (strpos($url, '//') === 0) {
        $url = 'https:' . $url;
    }
    return substr(md5($url), 0, 10);
}

/**
 * Download a remote asset into uploads/cms so the site stops depending on a
 * third-party host. Returns the stored path on success.
 */
function cms_download_remote(string $url): array
{
    $url = trim($url);
    if (!cms_is_remote($url)) {
        return ['ok' => false, 'message' => 'Not a remote URL.'];
    }
    if (strpos($url, '//') === 0) {
        $url = 'https:' . $url;
    }
    /* The server fetches this URL, so it must not be pointed at the server's
       own network: localhost, the LAN, or a cloud metadata address. */
    if (!cms_public_host($url)) {
        return ['ok' => false, 'message' => 'That address points at a private or local network and cannot be downloaded.'];
    }

    $body = null;
    $contentType = '';

    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            // Redirects are followed by hand below, so each hop is checked.
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_TIMEOUT        => 45,
            CURLOPT_CONNECTTIMEOUT => 15,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_PROTOCOLS      => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_MAXFILESIZE    => CMS_MAX_BYTES,
            CURLOPT_USERAGENT      => 'Spectranox-CMS/1.0',
        ]);
        for ($hop = 0; $hop <= 5; $hop++) {
            curl_setopt($ch, CURLOPT_URL, $url);
            $body = curl_exec($ch);
            $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $next = (string)curl_getinfo($ch, CURLINFO_REDIRECT_URL);
            if ($status >= 300 && $status < 400 && $next !== '') {
                if (!preg_match('#^https?://#i', $next) || !cms_public_host($next)) {
                    curl_close($ch);
                    return ['ok' => false, 'message' => 'The download redirected to a private or non-web address.'];
                }
                $url = $next;
                continue;
            }
            break;
        }
        $contentType = (string)curl_getinfo($ch, CURLINFO_CONTENT_TYPE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($body === false || $status >= 400) {
            return ['ok' => false, 'message' => 'Download failed (' . ($err !== '' ? $err : 'HTTP ' . $status) . ').'];
        }
    } else {
        $ctx = stream_context_create(['http' => ['timeout' => 45, 'user_agent' => 'Spectranox-CMS/1.0', 'follow_location' => 0]]);
        $body = @file_get_contents($url, false, $ctx);
        if ($body === false) {
            return ['ok' => false, 'message' => 'Download failed (allow_url_fopen unavailable or host unreachable).'];
        }
        foreach ($http_response_header ?? [] as $header) {
            if (stripos($header, 'content-type:') === 0) {
                $contentType = trim(substr($header, 13));
            }
        }
    }

    if ($body === null || $body === '' || strlen((string)$body) > CMS_MAX_BYTES) {
        return ['ok' => false, 'message' => 'Remote file was empty or too large.'];
    }

    // Work out an extension: prefer the URL, fall back to the content type.
    $ext = cms_ext((string)(parse_url($url, PHP_URL_PATH) ?: ''));
    $mimeSent = strtolower(trim(explode(';', $contentType)[0]));
    if ($ext === 'svg' || $ext === 'svgz' || $mimeSent === 'image/svg+xml') {
        return ['ok' => false, 'message' => 'SVG files cannot be downloaded into the site. Use a PNG, JPG or WebP link instead.'];
    }
    if (!in_array($ext, CMS_STORE_EXT, true)) {
        $map = [
            'image/jpeg' => 'jpg', 'image/jpg' => 'jpg', 'image/png' => 'png',
            'image/webp' => 'webp', 'image/gif' => 'gif',
            'image/avif' => 'avif', 'image/bmp' => 'bmp', 'image/x-icon' => 'ico',
            'video/mp4' => 'mp4', 'video/webm' => 'webm', 'video/quicktime' => 'mov',
        ];
        $mime = strtolower(trim(explode(';', $contentType)[0]));
        $ext = $map[$mime] ?? 'jpg';
    }

    $host = (string)preg_replace('/[^a-z0-9]+/i', '-', (string)parse_url($url, PHP_URL_HOST));
    $stem = pathinfo((string)parse_url($url, PHP_URL_PATH), PATHINFO_FILENAME);
    // No dots in the stem: "x.php" must not survive as "x.php.png".
    $stem = str_replace('.', '_', cms_safe_name($stem !== '' ? $stem : 'asset'));
    $fileName = 'remote_' . $host . '_' . cms_remote_key($url) . '_' . $stem . '.' . $ext;

    $dest = cms_upload_dir() . $fileName;
    if (file_put_contents($dest, $body) === false) {
        return ['ok' => false, 'message' => 'Could not write the downloaded file to disk.'];
    }
    if (!cms_content_ok($ext, $dest)) {
        @unlink($dest);
        return ['ok' => false, 'message' => 'The downloaded file is not a usable image or video.'];
    }

    return [
        'ok'   => true,
        'path' => 'api/' . CMS_UPLOAD_REL . '/' . $fileName,
        'type' => in_array($ext, CMS_VIDEO_EXT, true) ? 'video' : 'image',
    ];
}

/** Delete a file we own (never touches source assets or remote URLs). */
function cms_unlink_owned(?string $stored): void
{
    $s = trim((string)$stored);
    if ($s === '' || cms_is_remote($s)) return;
    if (strpos($s, 'api/' . CMS_UPLOAD_REL . '/') !== 0) return;
    /* The prefix alone is not enough: "api/uploads/cms/../../x" passes it.
       guard_unlink_within() refuses "..", backslashes and NUL, resolves the
       path and deletes only inside uploads/cms. */
    guard_unlink_within($s, cms_upload_dir());
}

function cms_ensure_schema(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS page_media (
        id INT AUTO_INCREMENT PRIMARY KEY,
        media_key VARCHAR(190) NOT NULL,
        page_key VARCHAR(120) NOT NULL,
        page_name VARCHAR(190) NOT NULL,
        page_route VARCHAR(190) NOT NULL DEFAULT '/',
        page_scope VARCHAR(16) NOT NULL DEFAULT 'page',
        nav_order INT NOT NULL DEFAULT 900,
        block_key VARCHAR(190) NOT NULL,
        block_name VARCHAR(190) NOT NULL,
        block_order INT NOT NULL DEFAULT 0,
        media_name VARCHAR(255) NOT NULL,
        media_type VARCHAR(10) NOT NULL DEFAULT 'image',
        origin VARCHAR(16) NOT NULL DEFAULT 'scanned',
        match_key VARCHAR(255) NOT NULL DEFAULT '',
        anchor_key VARCHAR(255) NOT NULL DEFAULT '',
        original_url TEXT NULL,
        web_url VARCHAR(500) NULL,
        local_url VARCHAR(500) NULL,
        current_url VARCHAR(500) NULL,
        alt_text VARCHAR(255) NULL,
        source_file VARCHAR(255) NULL,
        source_line INT NULL,
        sort_order INT NOT NULL DEFAULT 0,
        is_hidden TINYINT(1) NOT NULL DEFAULT 0,
        is_orphan TINYINT(1) NOT NULL DEFAULT 0,
        sync_token VARCHAR(40) NULL,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        UNIQUE KEY uq_page_media_key (media_key),
        KEY idx_page_media_page (page_key),
        KEY idx_page_media_route (page_route),
        KEY idx_page_media_match (match_key(180))
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");

    // Auto-migration for installs created before nav_order existed.
    try {
        $pdo->exec("ALTER TABLE page_media ADD COLUMN nav_order INT NOT NULL DEFAULT 900 AFTER page_scope");
    } catch (PDOException $e) {
        // already present
    }
}

/* ------------------------------------------------------------------ input */

$input = guard_body();
$action = guard_str($input['action'] ?? $_GET['action'] ?? 'tree', 20);

try {
    /** @var PDO $pdo */
    $pdo = require __DIR__ . '/connection.php';
    // page_media is created by the migration block in connection.php; this
    // used to run CREATE TABLE + ALTER on every public page load.

    // `overrides` is what the public site calls on every page load.
    $user = null;
    if ($action !== 'overrides') {
        $user = guard_user($pdo);
        if ($user === null) {
            respond(401, false, 'Session ID is required.');
        }
        if (!guard_can($user, 'content')) {
            guard_log($pdo, $user, 'access_denied', [
                'category' => 'security', 'level' => 'warning',
                'summary'  => 'Tried to use the page media CMS (' . $action . ') without permission',
            ]);
            respond(403, false, 'You do not have access to this.');
        }
        if (in_array($action, ['sync', 'localize', 'add', 'save', 'delete', 'restore'], true)
            && ($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
            respond(405, false, 'Method not allowed.');
        }
    }

    $mlog = static function (string $act, string $summary, $targetId = null, array $meta = [], string $level = 'info') use ($pdo, &$user): void {
        guard_log($pdo, $user, $act, [
            'category' => 'content', 'level' => $level,
            'target'   => ['page_media', $targetId],
            'summary'  => $summary,
            'meta'     => $meta,
        ]);
    };

    /* ------------------------------------------------------------ overrides */

    if ($action === 'overrides') {
        $stmt = $pdo->query("SELECT page_route, page_scope, match_key, anchor_key, media_type, media_name,
                                    alt_text, origin, is_hidden, sort_order,
                                    COALESCE(NULLIF(current_url, ''), NULLIF(local_url, '')) AS effective_url
                             FROM page_media
                             WHERE is_hidden = 1
                                OR origin = 'custom'
                                OR (current_url IS NOT NULL AND current_url <> '')
                                -- once a global URL has been pulled onto our own
                                -- server, the live page serves the local copy
                                OR (original_url LIKE 'http%' AND local_url IS NOT NULL AND local_url <> '')
                             ORDER BY page_route, block_key, sort_order, id");

        $routes = [];
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $route = $row['page_scope'] === 'global' ? '*' : $row['page_route'];
            if (!isset($routes[$route])) {
                $routes[$route] = ['replace' => new stdClass(), 'hide' => [], 'add' => []];
            }
            if ((int)$row['is_hidden'] === 1) {
                if ($row['origin'] === 'scanned' && $row['match_key'] !== '') {
                    $routes[$route]['hide'][] = $row['match_key'];
                }
                continue;
            }
            $url = cms_public_url($row['effective_url']);
            if ($url === null) {
                continue;
            }
            if ($row['origin'] === 'custom') {
                $routes[$route]['add'][] = [
                    'anchor' => $row['anchor_key'],
                    'url'    => $url,
                    'type'   => $row['media_type'],
                    'alt'    => (string)$row['alt_text'],
                    'name'   => $row['media_name'],
                ];
            } elseif ($row['match_key'] !== '') {
                $routes[$route]['replace']->{$row['match_key']} = $url;
            }
        }

        $version = (string)$pdo->query("SELECT COALESCE(UNIX_TIMESTAMP(MAX(updated_at)), 0) FROM page_media")->fetchColumn();
        respond(200, true, 'Overrides retrieved.', ['version' => $version, 'routes' => $routes ?: new stdClass()]);
    }

    /* ----------------------------------------------------------------- sync */

    if ($action === 'sync') {
        $manifest = $input['manifest'] ?? null;
        if (!is_array($manifest)) {
            $file = __DIR__ . '/page-media-manifest.json';
            if (!is_file($file)) {
                respond(404, false, 'page-media-manifest.json not found. Run "npm run scan:media" in the frontend first.');
            }
            $manifest = json_decode((string)file_get_contents($file), true);
        }
        if (!is_array($manifest) || !isset($manifest['pages']) || !is_array($manifest['pages'])) {
            respond(422, false, 'Manifest is missing or malformed.');
        }

        $token = substr(md5(uniqid('sync', true)), 0, 32);
        $inserted = 0;
        $updated = 0;

        $find = $pdo->prepare("SELECT id, original_url, local_url FROM page_media WHERE media_key = :k");
        $ins = $pdo->prepare("INSERT INTO page_media
            (media_key, page_key, page_name, page_route, page_scope, nav_order, block_key, block_name, block_order,
             media_name, media_type, origin, match_key, original_url, web_url, local_url,
             alt_text, source_file, source_line, sort_order, sync_token)
            VALUES (:media_key, :page_key, :page_name, :page_route, :page_scope, :nav_order, :block_key, :block_name, :block_order,
             :media_name, :media_type, 'scanned', :match_key, :original_url, :web_url, :local_url,
             :alt_text, :source_file, :source_line, :sort_order, :token)");
        $upd = $pdo->prepare("UPDATE page_media SET
              page_key = :page_key, page_name = :page_name, page_route = :page_route, page_scope = :page_scope,
              nav_order = :nav_order, block_key = :block_key, block_name = :block_name, block_order = :block_order,
              media_name = :media_name, media_type = :media_type, match_key = :match_key,
              original_url = :original_url, web_url = :web_url, local_url = :local_url,
              alt_text = CASE WHEN alt_text IS NULL OR alt_text = '' THEN :alt_text ELSE alt_text END,
              source_file = :source_file, source_line = :source_line, sort_order = :sort_order,
              is_orphan = 0, sync_token = :token
            WHERE id = :id");

        foreach ($manifest['pages'] as $page) {
            $blockOrder = 0;
            foreach (($page['blocks'] ?? []) as $block) {
                $blockOrder++;
                foreach (($block['media'] ?? []) as $idx => $media) {
                    $mediaKey = (string)($media['key'] ?? ($page['key'] . '__' . $block['key'] . '__' . ($idx + 1)));
                    $params = [
                        ':page_key'     => (string)($page['key'] ?? 'unknown'),
                        ':page_name'    => (string)($page['name'] ?? 'Unknown page'),
                        ':page_route'   => (string)($page['route'] ?? '/'),
                        ':page_scope'   => (string)($page['scope'] ?? 'page'),
                        ':nav_order'    => (int)($page['navOrder'] ?? 900),
                        ':block_key'    => (string)($block['key'] ?? 'content'),
                        ':block_name'   => (string)($block['name'] ?? 'Content'),
                        ':block_order'  => $blockOrder,
                        ':media_name'   => (string)($media['name'] ?? $mediaKey),
                        ':media_type'   => (($media['type'] ?? 'image') === 'video') ? 'video' : 'image',
                        ':match_key'    => (string)($media['matchKey'] ?? cms_match_key((string)($media['url'] ?? ''))),
                        ':original_url' => (string)($media['url'] ?? ''),
                        ':web_url'      => (string)($media['webUrl'] ?? $media['url'] ?? ''),
                        ':alt_text'     => (string)($media['alt'] ?? ''),
                        ':source_file'  => (string)($media['file'] ?? ''),
                        ':source_line'  => (int)($media['line'] ?? 0),
                        ':sort_order'   => (int)($media['sort'] ?? $idx),
                        ':token'        => $token,
                    ];

                    $find->execute([':k' => $mediaKey]);
                    $row = $find->fetch(PDO::FETCH_ASSOC);
                    if ($row) {
                        $mirrored = (string)($media['localUrl'] ?? '');
                        $storedLocal = (string)($row['local_url'] ?? '');
                        $newOriginal = $params[':original_url'];

                        if ($mirrored !== '') {
                            // The scanner mirrored a local asset for this slot.
                            $localUrl = $mirrored;
                        } elseif (
                            $storedLocal !== ''
                            && cms_is_remote($newOriginal)
                            && strpos($storedLocal, '_' . cms_remote_key($newOriginal) . '_') === false
                        ) {
                            // Blocks shift as pages are edited, so a slot can end up
                            // pointing at a different source URL. The copy we already
                            // downloaded belongs to the old one — drop it so the next
                            // localize pass fetches the right file instead of silently
                            // serving the wrong image.
                            $localUrl = null;
                        } else {
                            $localUrl = $storedLocal !== '' ? $storedLocal : null;
                        }

                        $upd->execute($params + [
                            ':id'        => (int)$row['id'],
                            ':local_url' => $localUrl,
                        ]);
                        $updated++;
                    } else {
                        $ins->execute($params + [
                            ':media_key' => $mediaKey,
                            ':local_url' => ((string)($media['localUrl'] ?? '')) ?: null,
                        ]);
                        $inserted++;
                    }
                }
            }
        }

        // Rows the source no longer references. Anything an admin has touched
        // stays visible (flagged "Stale"); untouched leftovers are pruned.
        $orphan = $pdo->prepare("UPDATE page_media SET is_orphan = 1
                                 WHERE origin = 'scanned' AND (sync_token IS NULL OR sync_token <> :token)");
        $orphan->execute([':token' => $token]);
        $orphaned = $orphan->rowCount();

        $prune = $pdo->prepare("DELETE FROM page_media
                                WHERE origin = 'scanned' AND is_orphan = 1 AND is_hidden = 0
                                  AND (current_url IS NULL OR current_url = '')
                                  AND (sync_token IS NULL OR sync_token <> :token)");
        $prune->execute([':token' => $token]);

        $mlog('page_media.sync', "Page media synced: {$inserted} new, {$updated} refreshed, {$orphaned} orphaned", null,
            ['inserted' => $inserted, 'updated' => $updated, 'orphaned' => $orphaned]);
        respond(200, true, "Sync complete — {$inserted} new, {$updated} refreshed.", [
            'inserted'    => $inserted,
            'updated'     => $updated,
            'orphaned'    => $orphaned,
            'pruned'      => $prune->rowCount(),
            'generatedAt' => (string)($manifest['generatedAt'] ?? ''),
        ]);
    }

    /* ------------------------------------------------------------- localize */

    if ($action === 'localize') {
        $id = (int)($input['id'] ?? 0);
        $limit = max(1, min(25, (int)($input['limit'] ?? 8)));
        $force = !empty($input['force']);

        if ($id > 0) {
            $stmt = $pdo->prepare("SELECT * FROM page_media WHERE id = :id");
            $stmt->execute([':id' => $id]);
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        } else {
            $sql = $force
                ? "SELECT * FROM page_media WHERE original_url LIKE 'http%'"
                : "SELECT * FROM page_media WHERE original_url LIKE 'http%' AND (local_url IS NULL OR local_url = '')";
            $stmt = $pdo->prepare($sql . " ORDER BY id LIMIT {$limit}");
            $stmt->execute();
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        }

        $done = 0;
        $failed = [];
        $save = $pdo->prepare("UPDATE page_media SET local_url = :local_url, media_type = :media_type WHERE id = :id");

        foreach ($rows as $row) {
            $source = (string)($row['original_url'] ?? '');
            if (!cms_is_remote($source)) {
                continue;
            }
            $res = cms_download_remote($source);
            if ($res['ok']) {
                $save->execute([
                    ':local_url'  => $res['path'],
                    ':media_type' => $res['type'],
                    ':id'         => (int)$row['id'],
                ]);
                $done++;
            } else {
                $failed[] = ['id' => (int)$row['id'], 'url' => $source, 'reason' => $res['message']];
            }
        }

        $remaining = (int)$pdo->query("SELECT COUNT(*) FROM page_media
                                       WHERE original_url LIKE 'http%'
                                         AND (local_url IS NULL OR local_url = '')")->fetchColumn();

        $mlog('page_media.localize', "Downloaded {$done} remote media file(s) to the server" . ($failed ? ', ' . count($failed) . ' failed' : ''),
            $id > 0 ? $id : null, ['downloaded' => $done, 'failed' => count($failed)]);
        respond(200, true, "Downloaded {$done} remote file(s) to the server.", [
            'downloaded' => $done,
            'remaining'  => $remaining,
            'failed'     => $failed,
        ]);
    }

    /* ------------------------------------------------------------------ add */

    if ($action === 'add') {
        $pageKey = trim((string)($input['page_key'] ?? $_POST['page_key'] ?? ''));
        $blockKey = trim((string)($input['block_key'] ?? $_POST['block_key'] ?? ''));
        if ($pageKey === '' || $blockKey === '') {
            respond(422, false, 'Page and block are required.');
        }

        $ref = $pdo->prepare("SELECT page_name, page_route, page_scope, block_name, block_order, match_key
                              FROM page_media WHERE page_key = :p AND block_key = :b
                              ORDER BY origin = 'scanned' DESC, sort_order LIMIT 1");
        $ref->execute([':p' => $pageKey, ':b' => $blockKey]);
        $meta = $ref->fetch(PDO::FETCH_ASSOC);
        if (!$meta) {
            respond(404, false, 'That page/block is not registered. Run a sync first.');
        }

        $url = guard_url($input['media_url'] ?? '', 500);
        if ($url === null) {
            respond(422, false, 'The media link must be a web address (https://…) or a site path.');
        }
        if ($url !== '' && cms_is_remote($url) && !cms_public_host($url)) {
            respond(422, false, 'That address points at a private or local network and cannot be used.');
        }
        $localUrl = null;
        $type = (($input['media_type'] ?? $_POST['media_type'] ?? 'image') === 'video') ? 'video' : 'image';

        if (isset($_FILES['media_file']) && ($_FILES['media_file']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
            $res = cms_store_upload($_FILES['media_file'], 'block');
            if (!$res['ok']) respond(422, false, $res['message']);
            $localUrl = $res['path'];
            $type = $res['type'];
        } elseif ($url !== '' && cms_is_remote($url)) {
            $res = cms_download_remote($url);          // "download it to local and save it"
            if ($res['ok']) { $localUrl = $res['path']; $type = $res['type']; }
        } elseif ($url !== '') {
            $localUrl = $url;
            $type = cms_type_for($url, $type);
        }

        if ($localUrl === null && $url === '') {
            respond(422, false, 'Upload a file or provide a media URL.');
        }

        $next = $pdo->prepare("SELECT COALESCE(MAX(sort_order), 0) + 1 FROM page_media WHERE page_key = :p AND block_key = :b");
        $next->execute([':p' => $pageKey, ':b' => $blockKey]);
        $sort = (int)$next->fetchColumn();

        $name = guard_str($input['media_name'] ?? '', 255);
        if ($name === '') {
            $name = $meta['page_name'] . ' · ' . $meta['block_name'] . ' · ' . ($type === 'video' ? 'Video' : 'Image') . ' ' . $sort;
        }

        $stmt = $pdo->prepare("INSERT INTO page_media
            (media_key, page_key, page_name, page_route, page_scope, block_key, block_name, block_order,
             media_name, media_type, origin, match_key, anchor_key, original_url, local_url, current_url,
             alt_text, sort_order)
            VALUES (:media_key, :page_key, :page_name, :page_route, :page_scope, :block_key, :block_name, :block_order,
             :media_name, :media_type, 'custom', '', :anchor_key, :original_url, :local_url, :current_url,
             :alt_text, :sort_order)");
        $stmt->execute([
            ':media_key'    => $pageKey . '__' . $blockKey . '__custom-' . substr(md5(uniqid('m', true)), 0, 10),
            ':page_key'     => $pageKey,
            ':page_name'    => $meta['page_name'],
            ':page_route'   => $meta['page_route'],
            ':page_scope'   => $meta['page_scope'],
            ':block_key'    => $blockKey,
            ':block_name'   => $meta['block_name'],
            ':block_order'  => (int)$meta['block_order'],
            ':media_name'   => $name,
            ':media_type'   => $type,
            ':anchor_key'   => (string)$meta['match_key'],
            ':original_url' => $url !== '' ? $url : $localUrl,
            ':local_url'    => $localUrl,
            ':current_url'  => $localUrl ?: $url,
            ':alt_text'     => guard_str($input['alt_text'] ?? '', 255),
            ':sort_order'   => $sort,
        ]);
        $newId = (int)$pdo->lastInsertId();
        $mlog('page_media.create', 'Added ' . $type . ' "' . $name . '" to ' . $meta['page_name'] . ' / ' . $meta['block_name'], $newId);

        respond(200, true, 'Media added to the block.', ['id' => $newId]);
    }

    /* ----------------------------------------------------------------- save */

    if ($action === 'save') {
        $id = (int)($input['id'] ?? $_POST['id'] ?? 0);
        if ($id <= 0) {
            respond(422, false, 'A valid media ID is required.');
        }
        $stmt = $pdo->prepare("SELECT * FROM page_media WHERE id = :id");
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$row) {
            respond(404, false, 'Media item not found.');
        }

        $fields = [];
        $params = [':id' => $id];

        $newUrl = guard_url($input['media_url'] ?? '', 500);
        if ($newUrl === null) {
            respond(422, false, 'The media link must be a web address (https://…) or a site path.');
        }
        if ($newUrl !== '' && cms_is_remote($newUrl) && !cms_public_host($newUrl)) {
            respond(422, false, 'That address points at a private or local network and cannot be used.');
        }
        $replacement = null;
        $newType = null;

        if (isset($_FILES['media_file']) && ($_FILES['media_file']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
            $res = cms_store_upload($_FILES['media_file'], 'block');
            if (!$res['ok']) respond(422, false, $res['message']);
            $replacement = $res['path'];
            $newType = $res['type'];
        } elseif ($newUrl !== '' && $newUrl !== (string)$row['current_url']) {
            if (cms_is_remote($newUrl)) {
                $res = cms_download_remote($newUrl);   // keep a local copy of every global URL
                $replacement = $res['ok'] ? $res['path'] : $newUrl;
                $newType = $res['ok'] ? $res['type'] : cms_type_for($newUrl, (string)$row['media_type']);
            } else {
                $replacement = $newUrl;
                $newType = cms_type_for($newUrl, (string)$row['media_type']);
            }
        }

        if ($replacement !== null) {
            // Replacing an admin-uploaded file cleans up the file it supersedes.
            if ((string)$row['current_url'] !== '' && (string)$row['current_url'] !== (string)$row['local_url']) {
                cms_unlink_owned((string)$row['current_url']);
            }
            $fields[] = 'current_url = :current_url';
            $params[':current_url'] = $replacement;
            if ($newType !== null) {
                $fields[] = 'media_type = :media_type';
                $params[':media_type'] = $newType;
            }
            $fields[] = 'is_hidden = 0';
        }

        foreach (['media_name', 'alt_text'] as $col) {
            if (array_key_exists($col, $input) || array_key_exists($col, $_POST)) {
                $fields[] = "{$col} = :{$col}";
                $params[":{$col}"] = guard_str($input[$col] ?? $_POST[$col] ?? '', 255);
            }
        }
        if (array_key_exists('sort_order', $input) || array_key_exists('sort_order', $_POST)) {
            $fields[] = 'sort_order = :sort_order';
            $params[':sort_order'] = (int)($input['sort_order'] ?? $_POST['sort_order'] ?? 0);
        }
        if (array_key_exists('is_hidden', $input) || array_key_exists('is_hidden', $_POST)) {
            $fields[] = 'is_hidden = :is_hidden';
            $params[':is_hidden'] = !empty($input['is_hidden'] ?? $_POST['is_hidden'] ?? 0) ? 1 : 0;
        }
        if (!empty($input['reset']) || !empty($_POST['reset'])) {
            cms_unlink_owned((string)$row['current_url']);
            $fields[] = 'current_url = NULL';
            $fields[] = 'is_hidden = 0';
        }

        if (!$fields) {
            respond(422, false, 'Nothing to update.');
        }

        $pdo->prepare('UPDATE page_media SET ' . implode(', ', $fields) . ' WHERE id = :id')->execute($params);
        $what = [];
        if ($replacement !== null) $what[] = 'replaced';
        if (!empty($input['reset']) || !empty($_POST['reset'])) $what[] = 'reset to original';
        foreach (['media_name', 'alt_text', 'sort_order', 'is_hidden'] as $col) {
            if (array_key_exists($col, $input)) $what[] = $col;
        }
        $mlog('page_media.update', 'Updated media "' . $row['media_name'] . '" on ' . $row['page_name'] . ' (' . implode(', ', $what) . ')', $id,
            ['changes' => $what]);
        respond(200, true, 'Media updated successfully!');
    }

    /* --------------------------------------------------------------- delete */

    if ($action === 'delete') {
        $id = (int)($input['id'] ?? 0);
        if ($id <= 0) {
            respond(422, false, 'A valid media ID is required.');
        }
        $stmt = $pdo->prepare("SELECT * FROM page_media WHERE id = :id");
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$row) {
            respond(404, false, 'Media item not found.');
        }

        if ($row['origin'] === 'custom') {
            cms_unlink_owned((string)$row['current_url']);
            if ((string)$row['local_url'] !== (string)$row['current_url']) {
                cms_unlink_owned((string)$row['local_url']);
            }
            $pdo->prepare("DELETE FROM page_media WHERE id = :id")->execute([':id' => $id]);
            $mlog('page_media.delete', 'Deleted custom media "' . $row['media_name'] . '" from ' . $row['page_name'], $id, [], 'notice');
            respond(200, true, 'Media deleted.');
        }

        // Source-declared media cannot be removed from the JSX file, so it is
        // hidden on the live page instead — reversible via `restore`.
        $pdo->prepare("UPDATE page_media SET is_hidden = 1 WHERE id = :id")->execute([':id' => $id]);
        $mlog('page_media.hide', 'Hid media "' . $row['media_name'] . '" on ' . $row['page_name'], $id);
        respond(200, true, 'Media removed from the live page. You can restore it any time.');
    }

    if ($action === 'restore') {
        $id = (int)($input['id'] ?? 0);
        if ($id <= 0) {
            respond(422, false, 'A valid media ID is required.');
        }
        $find = $pdo->prepare("SELECT media_name, page_name FROM page_media WHERE id = :id");
        $find->execute([':id' => $id]);
        $row = $find->fetch(PDO::FETCH_ASSOC);
        if (!$row) {
            respond(404, false, 'Media item not found.');
        }
        $pdo->prepare("UPDATE page_media SET is_hidden = 0 WHERE id = :id")->execute([':id' => $id]);
        $mlog('page_media.restore', 'Restored media "' . $row['media_name'] . '" on ' . $row['page_name'], $id);
        respond(200, true, 'Media restored to the live page.');
    }

    /* -------------------------------------------------------- tree / stats */

    if ($action === 'stats' || $action === 'tree') {
        $stats = $pdo->query("SELECT
              COUNT(*) AS total,
              COUNT(DISTINCT page_key) AS pages,
              COUNT(DISTINCT CONCAT(page_key, '::', block_key)) AS blocks,
              SUM(media_type = 'video') AS videos,
              SUM(original_url LIKE 'http%') AS remote,
              SUM(original_url LIKE 'http%' AND (local_url IS NULL OR local_url = '')) AS pending_download,
              SUM(current_url IS NOT NULL AND current_url <> '') AS overridden,
              SUM(is_hidden = 1) AS hidden,
              SUM(origin = 'custom') AS custom
            FROM page_media")->fetch(PDO::FETCH_ASSOC) ?: [];

        if ($action === 'stats') {
            respond(200, true, 'Stats retrieved.', ['stats' => $stats]);
        }

        $where = [];
        $params = [];
        if (($pageKey = trim((string)($_GET['page_key'] ?? $input['page_key'] ?? ''))) !== '') {
            $where[] = 'page_key = :page_key';
            $params[':page_key'] = $pageKey;
        }
        if (($q = trim((string)($_GET['q'] ?? $input['q'] ?? ''))) !== '') {
            $where[] = '(media_name LIKE :q OR block_name LIKE :q OR page_name LIKE :q OR original_url LIKE :q)';
            $params[':q'] = '%' . $q . '%';
        }
        $sql = "SELECT * FROM page_media"
             . ($where ? ' WHERE ' . implode(' AND ', $where) : '')
             // Site-header order (see NAV_ORDER in scan-page-media.mjs);
             // unlinked pages then shared groups fall in behind it.
             . " ORDER BY nav_order, page_scope = 'global', page_name, block_order, block_key, sort_order, id";
        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);

        $pages = [];
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $pk = $row['page_key'];
            if (!isset($pages[$pk])) {
                $pages[$pk] = [
                    'page_key'   => $pk,
                    'page_name'  => $row['page_name'],
                    'page_route' => $row['page_route'],
                    'page_scope' => $row['page_scope'],
                    'blocks'     => [],
                ];
            }
            $bk = $row['block_key'];
            if (!isset($pages[$pk]['blocks'][$bk])) {
                $pages[$pk]['blocks'][$bk] = [
                    'block_key'  => $bk,
                    'block_name' => $row['block_name'],
                    'media'      => [],
                ];
            }

            $effective = $row['current_url'] ?: ($row['local_url'] ?: ($row['web_url'] ?: $row['original_url']));
            $pages[$pk]['blocks'][$bk]['media'][] = [
                'id'           => (int)$row['id'],
                'media_key'    => $row['media_key'],
                'media_name'   => $row['media_name'],
                'media_type'   => $row['media_type'],
                'origin'       => $row['origin'],
                'alt_text'     => (string)$row['alt_text'],
                'original_url' => (string)$row['original_url'],
                'local_url'    => cms_public_url($row['local_url']),
                'current_url'  => cms_public_url($row['current_url']),
                'preview_url'  => cms_public_url($effective),
                'is_remote'    => cms_is_remote((string)$row['original_url']),
                'is_localized' => trim((string)$row['local_url']) !== '',
                'is_hidden'    => (int)$row['is_hidden'] === 1,
                'is_orphan'    => (int)$row['is_orphan'] === 1,
                'is_custom'    => $row['origin'] === 'custom',
                'is_replaced'  => trim((string)$row['current_url']) !== '',
                'source_file'  => (string)$row['source_file'],
                'source_line'  => (int)$row['source_line'],
                'sort_order'   => (int)$row['sort_order'],
                'updated_at'   => $row['updated_at'],
            ];
        }

        $tree = array_values(array_map(static function (array $p): array {
            $p['blocks'] = array_values($p['blocks']);
            return $p;
        }, $pages));

        respond(200, true, 'Page media retrieved.', ['stats' => $stats, 'pages' => $tree]);
    }

    respond(400, false, 'Invalid action specified.');

} catch (Throwable $e) {
    error_log('[spectranox] manage_page_media failed: ' . $e->getMessage());
    respond(500, false, 'Something went wrong. Please try again.');
}
