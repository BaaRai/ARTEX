<?php
declare(strict_types=1);

/* Addresses nobody opens by accident (/wp-login.php, /.env, /phpmyadmin …) and
   API addresses that do not exist lead here (.htaccess). The answer is an
   ordinary "not found"; the visit is noted and counts towards a block. */

require_once __DIR__ . '/_guard.php';
$pdo = require __DIR__ . '/connection.php';
$path = (string) (parse_url((string) ($_SERVER['REQUEST_URI'] ?? ''), PHP_URL_PATH) ?: '');
$known = (bool) preg_match('~\.env|\.git|\.aws|\.ssh|\.svn|wp-|wordpress|xmlrpc|phpmyadmin|pma|adminer|/cgi-bin|/vendor/|/\.well-known/.*\.php|shell|config\.(php|json|yml)|backup|dump|\.(sql|bak|old|zip|tar|gz|rar|7z|log|ini|asp|aspx|jsp|cgi)$~i', $path);
$user = guard_session_token() !== '' ? guard_user($pdo, true) : null;
if ($user === null || guard_privileges($user) === []) {
    shield_event($pdo, 'probe', $known ? 3 : 1, $known ? 30 : 6, $known ? 'Looked for a way in at a trap address' : 'Asked for an address that does not exist', ['stopped' => true]);
}
http_response_code(404);
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
echo "Not found\n";
