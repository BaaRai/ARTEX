<?php
/**
 * Spectranox — shared request guard.
 *
 * One include that every endpoint uses for the things that must not be
 * reimplemented per file: CORS, security headers, session authentication,
 * role checks, rate limiting, and error responses that do not leak internals.
 *
 * Usage:
 *     $pdo  = require __DIR__ . '/connection.php';
 *     require_once __DIR__ . '/_guard.php';
 *     guard_cors(['GET','POST']);
 *     $user = guard_require_role($pdo, ['admin','super_admin']);
 */

declare(strict_types=1);

/* Include only. api/.htaccess used to refuse direct requests to this file, but
   the live host (Hostinger hws) does not read .htaccess, so refuse them here. */
if (realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__) {
    http_response_code(404);
    exit;
}


/* --------------------------------------------------------------------------
   CORS

   The previous "Access-Control-Allow-Origin: *" let any site on the internet
   call these endpoints from a logged-in visitor's browser. The allow-list is
   read from config when present so production does not need a code change.
-------------------------------------------------------------------------- */
function guard_allowed_origins(): array
{
    $configured = getenv('SPECTRANOX_ALLOWED_ORIGINS');
    if (is_string($configured) && $configured !== '') {
        return array_filter(array_map('trim', explode(',', $configured)));
    }

    /* Whatever host this request actually arrived on, plus its www/apex twin.
       Naming a domain here would mean editing PHP every time the site moves;
       deriving it means the same upload works on any domain with no config.

       This is not a wildcard. The only origin it adds is one that matches the
       host the browser already resolved and connected to, so it can never
       authorise a third-party site. */
    $origins = [];
    $host = (string) ($_SERVER['HTTP_HOST'] ?? '');
    if ($host !== '' && preg_match('/^[A-Za-z0-9.\-:]+$/', $host)) {
        $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
            || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https')
            || (int) ($_SERVER['SERVER_PORT'] ?? 0) === 443;
        $scheme = $https ? 'https' : 'http';
        $origins[] = $scheme . '://' . $host;

        $bare = strtolower(preg_replace('/:\d+$/', '', $host));
        $twin = str_starts_with($bare, 'www.') ? substr($bare, 4) : 'www.' . $bare;
        $origins[] = $scheme . '://' . $twin;
    }

    /* The dev servers run on their own ports, which makes them genuinely
       cross-origin to the PHP under Apache. They are only added when this
       request itself arrived on a local or LAN-private host (2026-12-11
       security review): on the live domain a page on someone's own
       localhost:5173 must not be able to call the API with a visitor's
       session. */
    if (guard_is_local_host()) {
        $bareHost = strtolower(preg_replace('/:\d+$/', '', $host));
        $devHosts = ['localhost', '127.0.0.1'];
        if ($bareHost !== '' && !in_array($bareHost, $devHosts, true) && filter_var($bareHost, FILTER_VALIDATE_IP)) {
            $devHosts[] = $bareHost; // a LAN address, e.g. testing from a phone
        }
        foreach ($devHosts as $h) {
            $origins[] = 'http://' . $h;
            for ($port = 5173; $port <= 5180; $port++) {
                $origins[] = 'http://' . $h . ':' . $port;
            }
        }
    }
    return array_values(array_unique($origins));
}

/**
 * Did this request arrive on a local or LAN-private host name (localhost,
 * 127.0.0.1, ::1, 10/8, 172.16/12, 192.168/16)? Decides whether the dev
 * origins are allowed. Never true on the live domain.
 */
function guard_is_local_host(): bool
{
    $host = strtolower(trim((string) ($_SERVER['HTTP_HOST'] ?? '')));
    $host = preg_replace('/:\d+$/', '', $host);
    $host = trim((string) $host, '[]');
    if ($host === 'localhost' || str_ends_with($host, '.localhost')) {
        return true;
    }
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        if ($host === '::1' || str_starts_with($host, '127.')) {
            return true;
        }
        // A valid IP that fails the "no private range" filter is a LAN address.
        return !filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE);
    }
    return false;
}

/** Did the request come from this machine (REMOTE_ADDR loopback)? */
function guard_is_loopback_request(): bool
{
    $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
    return $ip === '::1' || str_starts_with($ip, '127.');
}

/** A person at this very computer, opening a local address. The dev server
    passes requests on from other devices too and names them last in
    X-Forwarded-For. Never true on the live site. */
function guard_is_this_computer(): bool
{
    $via = explode(',', (string) ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? '127.0.0.1'));
    $last = preg_replace('/^::ffff:/i', '', trim((string) end($via)));
    return guard_is_loopback_request() && guard_is_local_host() && ($last === '::1' || str_starts_with((string) $last, '127.'));
}

/**
 * config.local.php as an array (empty when absent). Read once per request.
 * Keys used here besides the database: site_url, trusted_proxies.
 */
function guard_config(): array
{
    static $cfg = null;
    if ($cfg === null) {
        $cfg = [];
        $file = __DIR__ . '/config.local.php';
        if (is_file($file)) {
            $v = include $file;
            if (is_array($v)) {
                $cfg = $v;
            }
        }
        /* 2026-12-26: config.keys.local.php, when present, adds settings to config.local.php without
           anybody editing that file (it holds the database login). A value already set in
           config.local.php wins; an empty one there is filled from here. The live server had
           no WhatsApp key, so nobody could sign up. Never in the repository or an upload zip. */
        $extra = __DIR__ . '/config.keys.local.php';
        if (is_file($extra)) {
            $more = include $extra;
            if (is_array($more)) {
                foreach ($more as $k => $val) {
                    if (is_string($k) && (!isset($cfg[$k]) || $cfg[$k] === '' || $cfg[$k] === null)) {
                        $cfg[$k] = $val;
                    }
                }
            }
        }
    }
    return $cfg;
}

function guard_cors(array $methods = ['GET', 'POST']): void
{
    $origin  = $_SERVER['HTTP_ORIGIN'] ?? '';
    $allowed = guard_allowed_origins();

    if ($origin !== '' && in_array($origin, $allowed, true)) {
        header('Access-Control-Allow-Origin: ' . $origin);
        header('Access-Control-Allow-Credentials: true');
        header('Vary: Origin');
    }

    header('Content-Type: application/json; charset=utf-8');
    header('Access-Control-Allow-Methods: ' . implode(', ', array_merge($methods, ['OPTIONS'])));
    header('Access-Control-Allow-Headers: Content-Type, X-Session-Id, X-Idle');

    // Defence in depth for anything that ends up rendered or embedded.
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Cross-Origin-Resource-Policy: same-site');
    header("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'");

    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'OPTIONS') {
        http_response_code(204);
        exit;
    }
}

/* -------------------------------------------------------------------------- */
function guard_json(int $code, array $payload): void
{
    http_response_code($code);
    echo json_encode($payload);
    exit;
}

function guard_ok(array $payload = []): void
{
    guard_json(200, array_merge(['success' => true], $payload));
}

/**
 * Never hand a database or exception message to the client: those disclose
 * table names, file paths and driver versions. The detail goes to the error
 * log, the caller gets a reference.
 */
function guard_fail(int $code, string $message, ?Throwable $e = null): void
{
    if ($e !== null) {
        error_log(sprintf('[spectranox] %s: %s in %s:%d', $message, $e->getMessage(), $e->getFile(), $e->getLine()));
    }
    guard_json($code, ['success' => false, 'message' => $message]);
}

/* --------------------------------------------------------------------------
   Uploads

   Every uploaded file is stored under a name built here, never under the name
   the browser sent. The upload folders carry .htaccess files that switch PHP
   off, but a host that does not read .htaccess (Hostinger's hws server, where
   spectranox.in runs since 2026-11-29) ignores them, and then a stored
   "shell.php" is a script anyone can run. So the extension must come from a
   whitelist, and nothing else in the name may look like one either.
-------------------------------------------------------------------------- */
const GUARD_UPLOAD_IMAGES    = ['png', 'jpg', 'jpeg', 'webp', 'gif', 'avif', 'heic'];
const GUARD_UPLOAD_VIDEOS    = ['mp4', 'webm', 'mov', 'm4v', 'ogv'];
const GUARD_UPLOAD_DOCUMENTS = ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'csv', 'zip'];

/**
 * A safe stored name for an upload, or null when its type is not allowed.
 * "Brief v2.final.PDF" -> "<prefix><time>_<random>_Brief_v2_final.pdf".
 * The stem keeps no dots, so "x.php.jpg" becomes "x_php.jpg" and no server can
 * read any part of it as a script extension. The random part stops anyone
 * guessing where another person's file was stored.
 */
function guard_upload_name(string $original, array $allowedExt, string $prefix = ''): ?string
{
    $base = basename(str_replace('\\', '/', $original));
    $ext  = strtolower((string) pathinfo($base, PATHINFO_EXTENSION));
    if ($ext === '' || !in_array($ext, $allowedExt, true)) {
        return null;
    }
    $stem = (string) preg_replace('/[^A-Za-z0-9_-]+/', '_', (string) pathinfo($base, PATHINFO_FILENAME));
    $stem = substr(trim($stem, '_-'), 0, 80);
    if ($stem === '') {
        $stem = 'file';
    }
    return $prefix . time() . '_' . bin2hex(random_bytes(4)) . '_' . $stem . '.' . $ext;
}

/**
 * Does the file's actual content match the extension it claims?
 *
 * The extension whitelist decides how the server will treat the stored file;
 * this decides whether the bytes are what the name says. Without it an HTML
 * page or a PHP script renamed to .jpg is stored and later served from this
 * origin. finfo reads the content, never the name.
 */
function guard_mime_matches(string $ext, string $mime): bool
{
    $mime = strtolower(trim(explode(';', $mime)[0]));
    // Never acceptable, whatever the extension claims.
    if (preg_match('#^(text/html|text/x-php|application/x-php|application/x-httpd-php|text/javascript|application/javascript|application/x-sh|text/x-shellscript|application/x-dosexec|application/x-executable)$#', $mime)) {
        return false;
    }
    if (in_array($ext, GUARD_UPLOAD_IMAGES, true) || in_array($ext, ['bmp', 'ico'], true)) {
        if ($mime === 'image/svg+xml') {
            return false;
        }
        if (str_starts_with($mime, 'image/')) {
            return true;
        }
        // Older libmagic builds do not know AVIF/HEIC yet.
        return in_array($ext, ['avif', 'heic'], true) && $mime === 'application/octet-stream';
    }
    if (in_array($ext, GUARD_UPLOAD_VIDEOS, true)) {
        return str_starts_with($mime, 'video/') || in_array($mime, ['application/ogg', 'audio/mp4', 'application/mp4', 'application/octet-stream'], true);
    }
    switch ($ext) {
        case 'pdf':
            return $mime === 'application/pdf';
        case 'doc': case 'xls': case 'ppt':
            return in_array($mime, ['application/msword', 'application/vnd.ms-excel', 'application/vnd.ms-powerpoint',
                'application/cdfv2', 'application/x-ole-storage', 'application/vnd.ms-office', 'application/octet-stream'], true);
        case 'docx': case 'xlsx': case 'pptx': case 'zip':
            return $mime === 'application/zip' || $mime === 'application/octet-stream'
                || str_starts_with($mime, 'application/vnd.openxmlformats-officedocument.');
        case 'txt': case 'csv':
            return in_array($mime, ['text/plain', 'text/csv', 'application/csv', 'inode/x-empty', 'application/x-empty'], true);
    }
    return false;
}

/**
 * Check one entry of $_FILES before anything is stored. Returns null when the
 * file may be stored, otherwise the message to show. Size, upload error,
 * extension and real content type are all checked here so no endpoint has to
 * remember all four.
 */
function guard_upload_check(array $file, array $allowedExt, int $maxBytes): ?string
{
    $err  = (int) ($file['error'] ?? UPLOAD_ERR_NO_FILE);
    $name = substr(basename(str_replace('\\', '/', (string) ($file['name'] ?? 'file'))), 0, 120);
    if ($err === UPLOAD_ERR_INI_SIZE || $err === UPLOAD_ERR_FORM_SIZE) {
        return sprintf('"%s" is too large. Please keep files under %d MB.', $name, (int) ceil($maxBytes / 1048576));
    }
    if ($err !== UPLOAD_ERR_OK) {
        return sprintf('"%s" did not upload cleanly. Please try again.', $name);
    }
    $tmp = (string) ($file['tmp_name'] ?? '');
    if ($tmp === '' || !is_uploaded_file($tmp)) {
        return sprintf('"%s" did not upload cleanly. Please try again.', $name);
    }
    if ((int) ($file['size'] ?? 0) > $maxBytes || (int) @filesize($tmp) > $maxBytes) {
        return sprintf('"%s" is too large. Please keep files under %d MB.', $name, (int) ceil($maxBytes / 1048576));
    }
    $ext = strtolower((string) pathinfo($name, PATHINFO_EXTENSION));
    if ($ext === '' || !in_array($ext, $allowedExt, true)) {
        return sprintf('"%s" is not an accepted file type. Accepted: %s.', $name, strtoupper(implode(', ', $allowedExt)));
    }
    if (class_exists('finfo')) {
        $mime = (string) (new finfo(FILEINFO_MIME_TYPE))->file($tmp);
        if (!guard_mime_matches($ext, $mime)) {
            return sprintf('"%s" does not look like a real %s file.', $name, strtoupper($ext));
        }
    }
    return null;
}

/** guard_upload_check() that stops the request with a 4xx when it fails. */
function guard_upload_require(array $file, array $allowedExt, int $maxBytes): void
{
    $problem = guard_upload_check($file, $allowedExt, $maxBytes);
    if ($problem !== null) {
        $tooBig = str_contains($problem, 'too large');
        guard_fail($tooBig ? 413 : 415, $problem);
    }
}

/**
 * A link that is safe to put in an href or src: http(s), or a path on this
 * site. Returns '' for an empty value and null for anything else, so
 * "javascript:", "data:" and "vbscript:" links can never be stored and later
 * rendered into the public site or the portal.
 */
function guard_url($value, int $max = 500): ?string
{
    $raw = (string) ($value ?? '');
    if (str_contains($raw, "\0")) {
        return null; // a NUL byte is never part of a real link
    }
    $v = trim((string) preg_replace('/[\x00-\x1F\x7F]+/', '', $raw));
    if ($v === '') {
        return '';
    }
    if (mb_strlen($v) > $max) {
        return null;
    }
    if (preg_match('#^https?://#i', $v)) {
        return filter_var($v, FILTER_VALIDATE_URL) ? $v : null;
    }
    // Protocol-relative and anything with a scheme ("javascript:") are refused.
    if (str_starts_with($v, '//') || preg_match('#^[a-z][a-z0-9+.\-]*:#i', $v)) {
        return null;
    }
    /* A relative path is later turned into a file path (and deleted or read)
       by some callers, so it may not climb out of where it points: no "..",
       no backslash, no percent-encoded dot, slash, backslash or NUL. */
    if (str_contains($v, '..') || str_contains($v, '\\') || preg_match('#%(2e|2f|5c|00)#i', $v)) {
        return null;
    }
    // A relative path: no quotes, angle brackets or whitespace.
    return preg_match('#^[A-Za-z0-9._~/%\-+?=&\#,()@!]+$#', $v) ? $v : null;
}

/** For anything placed in a mail header: no CR, LF or NUL, so no injected headers. */
function guard_header_text(string $v, int $max = 200): string
{
    return mb_substr(trim((string) preg_replace('/[\r\n\0]+/', ' ', $v)), 0, $max);
}

/** The user-facing refusal, naming what is accepted. */
function guard_upload_refuse(string $original, array $allowedExt): void
{
    $name = substr(basename(str_replace('\\', '/', $original)), 0, 120);
    guard_fail(415, sprintf(
        '"%s" is not an accepted file type. Accepted: %s.',
        $name,
        strtoupper(implode(', ', $allowedExt))
    ));
}

/* --------------------------------------------------------------------------
   Input
-------------------------------------------------------------------------- */
function guard_body(): array
{
    $raw  = file_get_contents('php://input');
    $json = json_decode((string) $raw, true);
    return is_array($json) ? $json : $_POST;
}

/** Trim, strip tags, and cap length so no single field can be used as a payload. */
function guard_str($value, int $max = 500): string
{
    $v = trim(strip_tags((string) ($value ?? '')));
    return mb_substr($v, 0, $max);
}

/* --------------------------------------------------------------------------
   Sessions

   The token is read from the X-Session-Id header first and only then from the
   query string, because query strings end up in access logs, browser history
   and Referer headers.
-------------------------------------------------------------------------- */
function guard_session_token(): string
{
    $header = $_SERVER['HTTP_X_SESSION_ID'] ?? '';
    if (is_string($header) && $header !== '') {
        return trim($header);
    }
    $body = guard_body();
    foreach ([$_GET['session_id'] ?? '', $body['session_id'] ?? ''] as $candidate) {
        if (is_string($candidate) && $candidate !== '') {
            return trim($candidate);
        }
    }
    return '';
}

/**
 * Resolve the caller. Returns the user row or null; never trusts an email,
 * id or role supplied by the request.
 */
/* A session lives at most this long from sign-in, however often it is used.
   Before 2026-12-11 tokens never expired, so a token copied off a shared
   computer or out of a log worked forever. */
const GUARD_SESSION_MAX_AGE = 30 * 86400;

/* And it ends sooner when nobody uses it (2026-12-27). People who can change
   the website or see other people's details get the short times: a team
   account left open on a desk is worth far more to a stranger. The portal's
   own background refreshes do not count as use (guard_is_idle_request). */
const GUARD_SESSION_IDLE = 7 * 86400;
const GUARD_TEAM_MAX_AGE = 12 * 3600;
const GUARD_TEAM_IDLE    = 2 * 3600;

/** The page says nobody has touched it for a while. Only ever shortens a session. */
function guard_is_idle_request(): bool
{
    return ($_SERVER['HTTP_X_IDLE'] ?? '') === '1';
}

/**
 * Issue a fresh session token for a user and record when it started.
 * Signing in replaces any earlier token, so only the newest device stays in.
 */
function guard_session_start(PDO $pdo, int $userId): string
{
    $token = bin2hex(random_bytes(32));
    $pdo->prepare(
        "UPDATE users SET session_id = :t, session_created_at = NOW(), session_last_seen = NOW() WHERE id = :id"
    )->execute([':t' => guard_token_hash($token), ':id' => $userId]);
    return $token;
}

/* Only a fingerprint of the token is stored (2026-12-24): somebody who reads
   the users table, or a backup of it, cannot sign in with what is there. */
function guard_token_hash(string $token): string
{
    return hash('sha256', strtolower($token));
}

/** End every session of a user (sign-out, password reset, expiry). */
function guard_session_end(PDO $pdo, int $userId): void
{
    try {
        $pdo->prepare("UPDATE users SET session_id = NULL, session_created_at = NULL, session_last_seen = NULL WHERE id = :id")
            ->execute([':id' => $userId]);
    } catch (Throwable $e) {
        $pdo->prepare("UPDATE users SET session_id = NULL WHERE id = :id")->execute([':id' => $userId]);
    }
}

/**
 * Laptop sessions (_os_link.php, 2026-12-26) are refused everywhere unless the
 * endpoint says, before it asks who is calling, that this very request may be
 * made with one. Call it only for what WEBSITE-SIGN-IN.md of the Security OS
 * project lists; $user['laptop'] is then set and the endpoint must answer less.
 */
function guard_allow_laptop(bool $ask = false): bool
{
    static $allowed = false;
    if (!$ask) {
        $allowed = true;
    }
    return $allowed;
}

/** For a laptop session that wants more than it may have: the page asks for the normal sign-in. */
function guard_confirm_needed(): never
{
    $say = 'Confirm it\'s you: please sign in to open this.';
    guard_json(401, ['success' => false, 'code' => 'confirm_needed', 'message' => $say, 'error' => ['code' => 'confirm_needed', 'message' => $say]]);
    exit;
}

/** Who holds this token as a laptop session. $quiet: only looking, so it is nobody, without an answer. */
function guard_laptop_user(PDO $pdo, string $tokenHash, bool $quiet): ?array
{
    require_once __DIR__ . '/_os_link.php';
    try {
        $use  = !$quiet && guard_allow_laptop(true);
        $user = osl_session_user($pdo, $tokenHash, $use);
    } catch (Throwable $e) {
        error_log('[spectranox] laptop session lookup failed: ' . $e->getMessage());
        return null;
    }
    if ($user === null || $quiet) {
        return null;
    }
    if (!$use) {
        guard_confirm_needed();
    }
    $GLOBALS['sx_actor'] = ['id' => $user['id'], 'email' => $user['email'], 'role' => $user['role'], 'team' => false];
    return $user;
}

/** $quiet is for code that looks before the endpoint had its say (the shield, trap.php). */
function guard_user(PDO $pdo, bool $quiet = false): ?array
{
    $token = guard_session_token();
    // Tokens are 64 hex characters. Anything else cannot match and is not worth a query.
    if ($token === '' || !preg_match('/^[a-f0-9]{64}$/i', $token)) {
        return null;
    }
    try {
        /* Ages are worked out by the database clock, so a PHP/MySQL timezone
           difference cannot make a session look older or younger than it is. */
        $st = $pdo->prepare(
            "SELECT id, name, email, role, privileges, session_id, two_step_at,
                    TIMESTAMPDIFF(SECOND, session_created_at, NOW()) AS session_age,
                    TIMESTAMPDIFF(SECOND, session_last_seen, NOW())  AS session_idle
             FROM users WHERE session_id = :t LIMIT 1"
        );
        $token = guard_token_hash($token);
        $st->execute([':t' => $token]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
    } catch (Throwable $e) {
        /* Refuse rather than guess. A simpler lookup used to run here; it had
           neither the expiry nor the privileges, so an admin with a short list
           would have had every area. */
        error_log('[spectranox] session lookup failed: ' . $e->getMessage());
        return null;
    }
    if (!$row) {
        return guard_laptop_user($pdo, $token, $quiet);
    }

    $age  = $row['session_age'];
    $seen = $row['session_idle'];
    $idle = $seen ?? $age;
    $team = guard_privileges($row) !== [];
    $over = null;
    if ($age !== null) {
        $over = (int) $age > ($team ? GUARD_TEAM_MAX_AGE : GUARD_SESSION_MAX_AGE) ? ($team ? 'after 12 hours' : 'after 30 days')
            : ((int) $idle > ($team ? GUARD_TEAM_IDLE : GUARD_SESSION_IDLE) ? ($team ? 'after 2 hours without use' : 'after 7 days without use') : null);
    }
    unset($row['session_age'], $row['session_idle']);

    try {
        if ($age === null) {
            /* A session issued before expiry existed. Its start is unknown, so
               it is treated as a day old: nobody is signed out by the upgrade,
               it still ends within 30 days, and it never counts as a recent
               sign-in where one is required (licence keys, 2026-12-23). */
            $pdo->prepare("UPDATE users SET session_created_at = NOW() - INTERVAL 1 DAY, session_last_seen = NOW() WHERE id = :id AND session_id = :t")
                ->execute([':id' => $row['id'], ':t' => $token]);
        } elseif ($over !== null) {
            $pdo->prepare("UPDATE users SET session_id = NULL, session_created_at = NULL, session_last_seen = NULL WHERE id = :id AND session_id = :t")
                ->execute([':id' => $row['id'], ':t' => $token]);
            guard_log($pdo, $row, 'session.expired', [
                'category' => 'auth',
                'summary'  => 'Session ended ' . $over,
                'target'   => ['user', $row['id']],
            ]);
            return null;
        } elseif (($seen === null || (int) $idle > 300) && !guard_is_idle_request()) {
            // Written at most every five minutes, not on every request.
            $pdo->prepare("UPDATE users SET session_last_seen = NOW() WHERE id = :id AND session_id = :t")
                ->execute([':id' => $row['id'], ':t' => $token]);
        }
    } catch (Throwable $e) {
        error_log('[spectranox] session touch failed: ' . $e->getMessage());
        if ($over !== null) {
            return null; // over is over, also when it could not be written down
        }
    }
    /* "Two-step sign-in for the whole team" is on and this team member has not
       set it up: an ordinary account until they do (security-ops.php). */
    if ($row['two_step_at'] === null && guard_privileges($row) !== [] && function_exists('shield_setting')
        && shield_setting($pdo, 'team_two_step') === '1') {
        $row['role'] = 'client';
        $row['privileges'] = '[]';
        $row['two_step_needed'] = true;
    }
    $GLOBALS['sx_actor'] = ['id' => (int) $row['id'], 'email' => $row['email'], 'role' => $row['role'], 'team' => guard_privileges($row) !== []];
    return $row;
}

/** What is wrong with a new password, or null. One rule for sign-up and reset. */
function guard_password_problem(string $password, string $email = ''): ?string
{
    if (mb_strlen($password) < 8) {
        return 'Use at least 8 characters.';
    }
    if (mb_strlen($password) > 200) {
        return 'That password is too long.';
    }
    if (!preg_match('/\pL/u', $password) || !preg_match('/\d/', $password)) {
        return 'Include at least one letter and one number.';
    }
    $plain = strtolower($password);
    $bare = (string) preg_replace('/[^a-z]+/', '', strtr($plain, ['0' => 'o', '1' => 'i', '3' => 'e', '4' => 'a', '5' => 's', '@' => 'a', '$' => 's']));
    $common = ['password', 'passw', 'pass', 'qwerty', 'qwertyuiop', 'asdf', 'asdfgh', 'admin', 'administrator', 'welcome', 'letmein', 'iloveyou', 'abc', 'abcd',
        'abcdef', 'india', 'login', 'user', 'test', 'demo', 'monkey', 'dragon', 'football', 'cricket', 'sunshine', 'princess', 'master', 'superman', 'changeme',
        'secret', 'spectranox', 'spectranoxadmin', 'krishna', 'sairam', 'computer', 'qazwsx', 'zxcvbnm', 'google', 'a', 'aa', 'aaa'];
    $name = strtolower(explode('@', $email)[0]);
    if (in_array(rtrim($bare, 'i'), $common, true) || in_array($bare, $common, true) || in_array((string) preg_replace('/[^a-z]+/', '', $plain), $common, true)
        || preg_match('/^(.)\1+$/', $plain) || (strlen($name) > 3 && str_contains($plain, $name))) {
        return 'That password is too easy to guess. Please choose another one.';
    }
    return null;
}

require_once __DIR__ . '/_privileges.php';

function guard_require_session(PDO $pdo): array
{
    $user = guard_user($pdo);
    if ($user === null) {
        guard_fail(401, 'Please sign in to continue.');
    }
    return $user;
}

function guard_require_role(PDO $pdo, array $roles): array
{
    $user = guard_require_session($pdo);
    if (!in_array((string) ($user['role'] ?? ''), $roles, true)) {
        guard_log($pdo, $user, 'access_denied', [
            'category' => 'security',
            'level'    => 'warning',
            'summary'  => 'Tried to use an admin-only action without permission',
        ]);
        // 404-style wording: do not confirm to a non-admin that the resource exists.
        guard_fail(403, 'You do not have access to this.');
    }
    return $user;
}

/* --------------------------------------------------------------------------
   Activity and security log

   guard_log($pdo, $user, 'review.update', [
       'category' => 'content',          // auth | security | admin | content |
                                         // client | lead | project | settings
       'level'    => 'info',             // info | notice | warning | critical
       'target'   => ['review', 12],     // what was acted on
       'summary'  => 'Updated review #12 (Acme Corp)',
       'meta'     => ['fields' => ['rating']],
   ]);

   $user may be null (signed-out visitor) or an array with id/email/role, or
   just ['email' => ...] for a failed sign-in. Never pass passwords, tokens,
   OTPs or file contents in meta. Logging must never break the request.
-------------------------------------------------------------------------- */
/**
 * The visitor's address. X-Forwarded-For / CF-Connecting-IP are believed
 * ONLY when the connection itself comes from a proxy listed in
 * config.local.php 'trusted_proxies' (IPs or CIDR ranges; default none) or
 * the SPECTRANOX_TRUSTED_PROXIES environment variable. Anyone else can put
 * anything in those headers, which used to let one client dodge every rate
 * limit by changing a header.
 */
function guard_client_ip(): string
{
    $remote = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
    $trusted = guard_trusted_proxies();
    if ($remote !== '' && $trusted && guard_ip_in_list($remote, $trusted)) {
        $cf = trim((string) ($_SERVER['HTTP_CF_CONNECTING_IP'] ?? ''));
        if ($cf !== '' && filter_var($cf, FILTER_VALIDATE_IP)) {
            return substr($cf, 0, 64);
        }
        $xff = (string) ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? '');
        if ($xff !== '') {
            // Right to left: the first hop that is not one of our proxies.
            $hops = array_reverse(array_map('trim', explode(',', $xff)));
            foreach ($hops as $hop) {
                if (!filter_var($hop, FILTER_VALIDATE_IP)) {
                    break;
                }
                if (!guard_ip_in_list($hop, $trusted)) {
                    return substr($hop, 0, 64);
                }
            }
        }
    }
    return substr($remote, 0, 64);
}

/** One subscriber owns a whole IPv6 /64, so limits and blocks count that, not
    the single address. IPv4 written as IPv6 is the IPv4 address. */
function guard_ip_key(string $ip): string
{
    $b = @inet_pton($ip);
    if ($b === false || strlen($b) === 4) {
        return $ip;
    }
    if (str_starts_with($b, str_repeat("\0", 10) . "\xff\xff")) {
        return (string) inet_ntop(substr($b, 12));
    }
    return inet_ntop(substr($b, 0, 8) . str_repeat("\0", 8)) . '/64';
}

/**
 * The public addresses a web link leads to, or [] when any of them is on a
 * private, local or reserved network (server-side request forgery). Callers
 * must connect to one of the returned addresses, not look the name up again.
 */
function guard_public_ips(string $url): array
{
    $host = trim((string) parse_url($url, PHP_URL_HOST), '[]');
    if ($host === '') {
        return [];
    }
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        $ips = [$host];
    } else {
        $ips = [];
        foreach ((array) @dns_get_record($host, DNS_A | DNS_AAAA) as $r) {
            if (!empty($r['ip'])) { $ips[] = $r['ip']; }
            if (!empty($r['ipv6'])) { $ips[] = $r['ipv6']; }
        }
        $ips = $ips ?: array_values(array_filter((array) @gethostbynamel($host)));
    }
    foreach ($ips as $ip) {
        $b = (string) @inet_pton($ip);
        // Forms that carry an IPv4 address inside an IPv6 one, and shared carrier space.
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)
            || guard_ip_in_list($ip, ['::ffff:0:0/96', '::/96', '64:ff9b::/96', '64:ff9b:1::/48', '2002::/16', 'fe80::/10', 'fc00::/7', 'ff00::/8', '100.64.0.0/10', '192.0.0.0/24', '198.18.0.0/15', '224.0.0.0/4', '0.0.0.0/8'])
            || $b === '') {
            return [];
        }
    }
    return $ips;
}

function guard_trusted_proxies(): array
{
    $list = guard_config()['trusted_proxies'] ?? [];
    if (is_string($list)) {
        $list = explode(',', $list);
    }
    $env = getenv('SPECTRANOX_TRUSTED_PROXIES');
    if (is_string($env) && $env !== '') {
        $list = array_merge((array) $list, explode(',', $env));
    }
    return array_values(array_filter(array_map('trim', array_map('strval', (array) $list))));
}

/** Is $ip equal to, or inside a CIDR range of, any entry in $list? */
function guard_ip_in_list(string $ip, array $list): bool
{
    $bin = @inet_pton($ip);
    if ($bin === false) {
        return false;
    }
    foreach ($list as $entry) {
        $entry = trim((string) $entry);
        if ($entry === '') {
            continue;
        }
        if (!str_contains($entry, '/')) {
            if (@inet_pton($entry) === $bin) {
                return true;
            }
            continue;
        }
        [$net, $bits] = explode('/', $entry, 2);
        $netBin = @inet_pton($net);
        $bits = (int) $bits;
        if ($netBin === false || strlen($netBin) !== strlen($bin) || $bits < 0 || $bits > strlen($bin) * 8) {
            continue;
        }
        $bytes = intdiv($bits, 8);
        $rem   = $bits % 8;
        if (substr($bin, 0, $bytes) !== substr($netBin, 0, $bytes)) {
            continue;
        }
        if ($rem === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $rem)) & 0xFF;
        if ((ord($bin[$bytes]) & $mask) === (ord($netBin[$bytes]) & $mask)) {
            return true;
        }
    }
    return false;
}

function guard_log(PDO $pdo, ?array $user, string $action, array $opt = []): void
{
    try {
        $target = $opt['target'] ?? [null, null];
        $meta   = $opt['meta'] ?? null;
        if (is_array($meta)) {
            foreach (['password', 'pass', 'confirmPassword', 'token', 'session_id', 'otp', 'idToken',
                      'id_token', 'firebase_id_token', 'secret', 'phone_proof', 'key', 'code'] as $k) {
                unset($meta[$k]);
            }
        }
        $st = $pdo->prepare(
            "INSERT INTO activity_log
                (level, category, action, user_id, user_email, user_role,
                 target_type, target_id, summary, meta, ip, user_agent, endpoint)
             VALUES (:level, :category, :action, :uid, :email, :role,
                 :ttype, :tid, :summary, :meta, :ip, :ua, :endpoint)"
        );
        $st->execute([
            ':level'    => substr((string) ($opt['level'] ?? 'info'), 0, 12),
            ':category' => substr((string) ($opt['category'] ?? 'admin'), 0, 24),
            ':action'   => substr($action, 0, 64),
            ':uid'      => isset($user['id']) ? (int) $user['id'] : null,
            ':email'    => isset($user['email']) ? substr((string) $user['email'], 0, 190) : null,
            ':role'     => isset($user['role']) ? substr((string) $user['role'], 0, 32) : null,
            ':ttype'    => ($target[0] ?? null) !== null ? substr((string) $target[0], 0, 48) : null,
            ':tid'      => ($target[1] ?? null) !== null ? substr((string) $target[1], 0, 64) : null,
            ':summary'  => isset($opt['summary']) ? mb_substr((string) $opt['summary'], 0, 500) : null,
            ':meta'     => $meta !== null ? mb_substr(json_encode($meta, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?: '', 0, 4000) : null,
            ':ip'       => guard_client_ip(),
            ':ua'       => substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 400),
            ':endpoint' => substr(basename((string) ($_SERVER['SCRIPT_NAME'] ?? '')) . ' ' . ($_SERVER['REQUEST_METHOD'] ?? ''), 0, 120),
        ]);
    } catch (Throwable $e) {
        error_log('[spectranox] activity log failed: ' . $e->getMessage());
    }
    if (function_exists('shield_signal')) {
        shield_signal($pdo, $user, $action, (string) ($opt['level'] ?? 'info'), (string) ($opt['category'] ?? 'admin'), (string) ($opt['summary'] ?? $action));
    }
}

/* --------------------------------------------------------------------------
   Rate limiting

   Backed by a table rather than APCu so it survives the shared-hosting setup
   this deploys to. Keyed on action plus client IP.
-------------------------------------------------------------------------- */
function guard_rate_limit(PDO $pdo, string $action, int $limit, int $windowSeconds): void
{
    try {
        // The rate_limit table is created by the migration block in connection.php.
        $ip     = guard_ip_key(guard_client_ip());
        $bucket = $action . '|' . ($ip !== '' ? $ip : 'unknown');

        // Housekeeping, cheap enough to run inline at this volume.
        $pdo->prepare("DELETE FROM rate_limit WHERE created_at < (NOW() - INTERVAL 1 DAY)")->execute();

        /* Written first, counted second: a burst sent at the same moment used
           to be counted before any of it was written, and all of it passed. */
        $pdo->prepare("INSERT INTO rate_limit (bucket) VALUES (:b)")->execute([':b' => $bucket]);
        $mine = (int) $pdo->lastInsertId();
        $st = $pdo->prepare(
            "SELECT COUNT(*) FROM rate_limit
             WHERE bucket = :b AND created_at > (NOW() - INTERVAL :w SECOND)"
        );
        $st->bindValue(':b', $bucket);
        $st->bindValue(':w', $windowSeconds, PDO::PARAM_INT);
        $st->execute();

        if ((int) $st->fetchColumn() > $limit) {
            // A refused request is not counted, so the wait really ends.
            $pdo->prepare("DELETE FROM rate_limit WHERE id = :i")->execute([':i' => $mine]);
            // One log line per window, or a flood would fill the log as well.
            if (!guard_rate_exceeded($pdo, 'said|' . $bucket, 1, $windowSeconds)) {
                guard_rate_record($pdo, 'said|' . $bucket);
                guard_log($pdo, null, 'rate_limited', [
                    'category' => 'security',
                    'level'    => 'warning',
                    'summary'  => 'Too many "' . $action . '" requests from one address',
                    'meta'     => ['bucket' => $action, 'limit' => $limit, 'window_s' => $windowSeconds],
                ]);
            }
            header('Retry-After: ' . $windowSeconds);
            guard_fail(429, 'Too many attempts. Please wait a few minutes and try again.');
        }
    } catch (Throwable $e) {
        // A limiter that breaks must not take the endpoint down with it.
        error_log('[spectranox] rate limit failed: ' . $e->getMessage());
    }
}

/**
 * A counter that is not tied to the caller's IP, for limits on a target
 * (failed sign-ins against one account from many addresses). Peek before the
 * attempt, record only the failures.
 */
function guard_rate_exceeded(PDO $pdo, string $bucket, int $limit, int $windowSeconds): bool
{
    try {
        $st = $pdo->prepare(
            "SELECT COUNT(*) FROM rate_limit WHERE bucket = :b AND created_at > (NOW() - INTERVAL :w SECOND)"
        );
        $st->bindValue(':b', substr($bucket, 0, 160));
        $st->bindValue(':w', $windowSeconds, PDO::PARAM_INT);
        $st->execute();
        return (int) $st->fetchColumn() >= $limit;
    } catch (Throwable $e) {
        return false;
    }
}

function guard_rate_record(PDO $pdo, string $bucket): void
{
    try {
        $pdo->prepare("INSERT INTO rate_limit (bucket) VALUES (:b)")->execute([':b' => substr($bucket, 0, 160)]);
    } catch (Throwable $e) {
        error_log('[spectranox] rate record failed: ' . $e->getMessage());
    }
}


/* --------------------------------------------------------------------------
   Stored paths (2026-12-11 security review)

   A path read from the database or a request is never handed to unlink(),
   readfile() and the like as it is. It is resolved with realpath() and must
   land inside the one folder it belongs to; "..", backslashes, NUL bytes,
   encoded dots/slashes and schemes are refused before that. A path like
   "api/uploads/cms/../../../../x" used to delete any file the web server
   could write.
-------------------------------------------------------------------------- */
function guard_path_within(?string $stored, string $baseDir): ?string
{
    $s = trim((string) $stored);
    if ($s === '' || str_contains($s, "\0") || str_contains($s, '\\') || str_contains($s, '..')
        || preg_match('#%(2e|2f|5c|00)#i', $s) || preg_match('#^[a-z][a-z0-9+.\-]*:#i', $s) || str_starts_with($s, '//')) {
        return null;
    }
    $s = ltrim($s, '/');
    if (str_starts_with($s, 'api/')) {
        $s = substr($s, 4);
    }
    $base = realpath($baseDir);
    $full = realpath(__DIR__ . '/' . $s);
    if ($base === false || $full === false || !is_file($full)) {
        return null;
    }
    $base = rtrim($base, '\\/') . DIRECTORY_SEPARATOR;
    return str_starts_with($full, $base) ? $full : null;
}

/** Delete a stored file only when it resolves inside $baseDir. */
function guard_unlink_within(?string $stored, string $baseDir): bool
{
    $full = guard_path_within($stored, $baseDir);
    return $full !== null && @unlink($full);
}

/**
 * Columns that can point at a file in api/uploads/. A file is only deleted
 * when none of them still names it (matched on the file name, so a link in
 * any form — "uploads/x", "api/uploads/x", a full URL — keeps it).
 */
const GUARD_UPLOAD_REFERENCES = [
    ['client_reviews', 'avatar_url'],
    ['client_review_videos', 'video_url'], ['client_review_videos', 'thumbnail_url'], ['client_review_videos', 'avatar_url'],
    ['showcase_project', 'project_image'], ['showcase_project', 'preview_images'],
    ['page_media', 'local_url'], ['page_media', 'current_url'], ['page_media', 'web_url'], ['page_media', 'original_url'],
    ['site_setting', 'setting_value'], ['project_team', 'image_url'], ['users', 'profile_pic'],
    ['portal_projects', 'file_path'], ['portal_projects', 'payment_screenshot'], ['portal_projects', 'signed_agreement'],
    ['portal_projects', 'admin_agreement_file'], ['project_file', 'path'], ['job_application', 'resume_path'],
    ['licence_pay', 'qr_path'], ['licence_order', 'pay_proof'],
];

/**
 * After a content row is deleted: remove the files it owned. Only files that
 * sit directly in api/uploads/ (never a sub-folder such as the private client
 * folder or resumes) and that no other row still references. Returns the
 * number of files removed. Never throws: a failed clean-up must not fail the
 * delete the admin asked for.
 */
function guard_delete_owned_uploads(PDO $pdo, array $storedPaths): int
{
    $removed = 0;
    $base = realpath(__DIR__ . '/uploads');
    if ($base === false) {
        return 0;
    }
    foreach (array_unique(array_filter(array_map('strval', $storedPaths))) as $stored) {
        try {
            $full = guard_path_within($stored, __DIR__ . '/uploads');
            if ($full === null || dirname($full) !== $base) {
                continue;
            }
            $name = basename($full);
            if ($name === '' || strcasecmp($name, 'index.html') === 0 || $name[0] === '.') {
                continue;
            }
            $like = '%' . addcslashes($name, '\\%_') . '%';
            $used = false;
            foreach (GUARD_UPLOAD_REFERENCES as [$table, $col]) {
                try {
                    $q = $pdo->prepare("SELECT 1 FROM `$table` WHERE `$col` LIKE :n LIMIT 1");
                    $q->execute([':n' => $like]);
                    if ($q->fetchColumn()) { $used = true; break; }
                } catch (Throwable $e) {
                    // table or column missing on this install: not a reference
                }
            }
            if (!$used && @unlink($full)) {
                $removed++;
            }
        } catch (Throwable $e) {
            error_log('[spectranox] upload clean-up failed: ' . $e->getMessage());
        }
    }
    return $removed;
}

/* --------------------------------------------------------------------------
   Server secrets and private uploads (2026-12-11 security review)

   app_secret holds values generated once per installation: the key that
   signs file links and the name of the private upload folder. Its own table,
   not site_setting, because cms-transfer.php exports and replaces
   site_setting between sites.
-------------------------------------------------------------------------- */
function guard_secret(PDO $pdo, string $key, int $bytes = 32): string
{
    static $cache = [];
    if (isset($cache[$key])) {
        return $cache[$key];
    }
    $read = static function () use ($pdo, $key) {
        $st = $pdo->prepare("SELECT secret_value FROM app_secret WHERE secret_key = :k");
        $st->execute([':k' => $key]);
        return $st->fetchColumn();
    };
    try {
        $v = $read();
    } catch (Throwable $e) {
        $pdo->exec(
            "CREATE TABLE IF NOT EXISTS app_secret (
                secret_key VARCHAR(64) PRIMARY KEY,
                secret_value VARCHAR(255) NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        );
        $v = false;
    }
    if (!is_string($v) || $v === '') {
        // INSERT IGNORE then read back: two first requests agree on one value.
        $pdo->prepare("INSERT IGNORE INTO app_secret (secret_key, secret_value) VALUES (:k, :v)")
            ->execute([':k' => $key, ':v' => bin2hex(random_bytes($bytes))]);
        $v = $read();
    }
    if (!is_string($v) || $v === '') {
        throw new RuntimeException('secret ' . $key . ' unavailable');
    }
    return $cache[$key] = $v;
}

/**
 * The private upload folder, relative to api/ ("uploads/private-<32 hex>"),
 * created with an empty index.html when missing. Client documents (payment
 * proofs, agreements, brief attachments, project files, CVs) are stored here
 * under random names and handed out through file.php.
 */
function guard_private_dir(PDO $pdo): string
{
    $rel = 'uploads/private-' . guard_secret($pdo, 'private_upload_dir', 16);
    $abs = __DIR__ . '/' . $rel;
    if (!is_dir($abs)) {
        @mkdir($abs, 0755, true);
    }
    if (!is_file($abs . '/index.html')) {
        @file_put_contents($abs . '/index.html', '');
    }
    // Read through file.php only; a stored path on its own opens nothing.
    if (!is_file($abs . '/.htaccess')) {
        @file_put_contents($abs . '/.htaccess', "Require all denied\n");
    }
    return $rel;
}

/** A stored name for a private file: random digits, then the original stem. */
function guard_private_name(string $original, array $allowedExt): ?string
{
    $base = basename(str_replace('\\', '/', $original));
    $ext  = strtolower((string) pathinfo($base, PATHINFO_EXTENSION));
    if ($ext === '' || !in_array($ext, $allowedExt, true)) {
        return null;
    }
    $stem = (string) preg_replace('/[^A-Za-z0-9_-]+/', '_', (string) pathinfo($base, PATHINFO_FILENAME));
    $stem = substr(trim($stem, '_-'), 0, 60);
    if ($stem === '') {
        $stem = 'file';
    }
    $digits = '';
    for ($i = 0; $i < 22; $i++) {
        $digits .= (string) random_int(0, 9);
    }
    return '1' . $digits . '_' . $stem . '.' . $ext;
}

const GUARD_FILE_LINK_TTL = 2 * 3600;

function guard_file_sig(PDO $pdo, string $kind, int $id, int $i, int $uid, int $exp): string
{
    $mac = hash_hmac('sha256', $kind . '|' . $id . '|' . $i . '|' . $uid . '|' . $exp, guard_secret($pdo, 'file_link_key'), true);
    return rtrim(strtr(base64_encode($mac), '+/', '-_'), '=');
}

/**
 * A link to file.php for one stored file, signed for this user for two
 * hours, so an <img src> or <a href> works without the X-Session-Id header.
 * Same "api/..." form as the stored paths.
 */
function guard_file_url(PDO $pdo, array $user, string $kind, int $id, int $i = 0): ?string
{
    try {
        $uid = (int) ($user['id'] ?? 0);
        $exp = time() + GUARD_FILE_LINK_TTL;
        return 'api/file.php?' . http_build_query([
            'kind' => $kind, 'id' => $id, 'i' => $i, 'u' => $uid, 'e' => $exp,
            't' => guard_file_sig($pdo, $kind, $id, $i, $uid, $exp),
        ]);
    } catch (Throwable $e) {
        error_log('[spectranox] file link failed: ' . $e->getMessage());
        return null;
    }
}

/**
 * Add *_url fields to a portal_projects row for every stored document:
 * file_path_urls (list, same order as file_path), payment_screenshot_url,
 * signed_agreement_url, admin_agreement_file_url. Nothing is removed.
 */
function guard_project_file_urls(PDO $pdo, array $user, array $p): array
{
    $id = (int) ($p['id'] ?? 0);
    $brief = [];
    $raw = trim((string) ($p['file_path'] ?? ''));
    if ($raw !== '') {
        $dec = str_starts_with($raw, '[') ? json_decode($raw, true) : null;
        $brief = is_array($dec) ? $dec : [$raw];
    }
    $p['file_path_urls'] = [];
    foreach (array_values($brief) as $n => $path) {
        $p['file_path_urls'][] = $path ? guard_file_url($pdo, $user, 'quote_attachment', $id, $n) : null;
    }
    foreach (['payment_screenshot' => 'payment', 'signed_agreement' => 'agreement', 'admin_agreement_file' => 'admin_agreement'] as $col => $kind) {
        if (array_key_exists($col, $p)) {
            $p[$col . '_url'] = trim((string) $p[$col]) !== '' ? guard_file_url($pdo, $user, $kind, $id) : null;
            $p[$col] = guard_hide_path($p[$col]);
        }
    }
    if ($brief) {
        $names = array_map('guard_hide_path', array_values($brief));
        $p['file_path'] = str_starts_with($raw, '[') ? json_encode($names, JSON_UNESCAPED_SLASHES) : $names[0];
    }
    return $p;
}

/** Where a private file lies is never sent out: the signed link opens it, the
    name is only for showing. Other paths are returned as they are. */
function guard_hide_path($stored)
{
    return is_string($stored) && str_contains($stored, '/private-') ? basename($stored) : $stored;
}
