<?php
declare(strict_types=1);

/* ---------------------------------------------------------------------------
 * Spectranox remote control — the signed-in user's conversation page.
 * DRAFT for the Spectranox website session to deploy on spectranox.in.
 *
 * What it does (REMOTE-CONTROL.md of the OS project, section 3):
 *   - identifies the signed-in website user (guard_user)
 *   - mints that user a short Firebase sign-in for their own area remote/<uid>
 *     (le_remote(), claim app=true: may write inbox messages, never conversations)
 *   - injects window.SPX_REMOTE = {uid, customToken, db, devices, firebase}
 *     BEFORE the page script, then serves live-build/security/remote-web/index.html
 *   - if remote is not available (not signed in / no active licence / feature off),
 *     serves the same page with SPX_REMOTE.available = false so it shows a plain
 *     "Remote control is not available yet." message.
 *
 * It reuses the server pieces the website already has — le_remote(), guard_user(),
 * le_web_key(), le_db_url() — so it needs NO new config. The Firebase web config is
 * derived from the web key + the database URL (only security_os_web_key is stored).
 *
 * THREE things for the website session to confirm on deploy (marked TODO below):
 *   1. require paths to _guard.php / _licence_engine.php / connection.php for the
 *      folder this page is served from;
 *   2. where index.html is on disk (REMOTE_PAGE_HTML);
 *   3. the login URL to send a signed-out visitor to (REMOTE_LOGIN_URL), or leave
 *      the in-page message.
 * ------------------------------------------------------------------------- */

require_once __DIR__ . '/_guard.php';            // TODO(website): adjust path for this page's folder
require_once __DIR__ . '/_licence_engine.php';   // TODO(website): adjust path

const REMOTE_PAGE_HTML = __DIR__ . '/remote-web/index.html';  // TODO(website): where index.html is deployed
const REMOTE_LOGIN_URL = '';                                   // TODO(website): e.g. '/login?next=/securityos/remote'; '' keeps the in-page message

header('Content-Type: text/html; charset=utf-8');
header('Cache-Control: no-store, private');

/** Build window.SPX_REMOTE from a signed-in user, or an {available:false} boot on any problem. */
function remote_boot(): array
{
    try {
        $pdo  = require __DIR__ . '/connection.php';   // TODO(website): adjust path
        $user = guard_user($pdo);
        if (!is_array($user) || (int) ($user['id'] ?? 0) < 1) {
            if (REMOTE_LOGIN_URL !== '') {
                header('Location: ' . REMOTE_LOGIN_URL, true, 302);
                exit;
            }
            return ['available' => false, 'reason' => 'sign_in'];
        }

        $r = le_remote($pdo, (int) $user['id']);       // {ok, uid, db, devices, custom_token} | {ok:false, reason}
        if (empty($r['ok'])) {
            return ['available' => false, 'reason' => (string) ($r['reason'] ?? 'unavailable')];
        }

        // Full Firebase web config, derived from the stored web key + database URL
        // (https://<project>-default-rtdb.firebaseio.com -> project id + authDomain).
        $dbUrl   = le_db_url();
        $project = preg_replace('#^https://([a-z0-9-]+?)(?:-default-rtdb)?\.(?:firebaseio\.com|firebasedatabase\.app).*$#', '$1', $dbUrl);

        return [
            'available'   => true,
            'uid'         => $r['uid'],
            'customToken' => $r['custom_token'],   // page expects camelCase
            'db'          => $r['db'],
            'devices'     => $r['devices'],
            'firebase'    => [
                'apiKey'      => le_web_key(),
                'authDomain'  => $project . '.firebaseapp.com',
                'projectId'   => $project,
                'databaseURL' => $dbUrl,
            ],
        ];
    } catch (Throwable $e) {
        error_log('[spectranox] remote page: ' . $e->getMessage());
        return ['available' => false, 'reason' => 'unavailable'];
    }
}

$boot = remote_boot();

$html = @file_get_contents(REMOTE_PAGE_HTML);
if ($html === false) {
    http_response_code(500);
    echo 'Remote control is not available yet.';
    exit;
}

// Inject the boot object just before the page's first Firebase script, so it is
// defined before the page runs. JSON is hardened against closing the <script>.
$flags  = JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT;
$inject = '<script>window.SPX_REMOTE=' . json_encode($boot, $flags) . ';</script>' . "\n";
$anchor = '<script src="https://www.gstatic.com/firebasejs/';
$pos    = strpos($html, $anchor);
if ($pos !== false) {
    $html = substr($html, 0, $pos) . $inject . substr($html, $pos);
} elseif (stripos($html, '</head>') !== false) {
    $html = preg_replace('#</head>#i', $inject . '</head>', $html, 1);
} else {
    $html = $inject . $html;
}

echo $html;
