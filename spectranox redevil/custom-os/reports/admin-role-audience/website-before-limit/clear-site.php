<?php
/**
 * Spectranox — wipe this browser's cache and cookies for the site.
 *
 * Called by the page (index.html's update script) right before it reloads onto
 * a new build, and when the page's own files failed to load. A page cannot
 * empty the browser's HTTP cache from JavaScript; this response header is the
 * only way a site can, and it also removes every cookie for the domain,
 * including HttpOnly ones that script cannot see.
 *
 * Deliberately NOT "storage": the client login (session_id) and the analytics
 * visitor id live in localStorage, and wiping them would log every client out
 * on every release.
 *
 * Browsers that do not support the header ignore it; the caller also reloads
 * through a fresh address (?_v=…), which works everywhere.
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['POST']);

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    guard_fail(405, 'Method not allowed.');
}

header('Clear-Site-Data: "cache", "cookies"');
header('Cache-Control: no-store, max-age=0');

guard_ok(['cleared' => ['cache', 'cookies']]);
