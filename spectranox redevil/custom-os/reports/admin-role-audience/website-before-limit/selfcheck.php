<?php
/* =============================================================================
   Is this server ready? (2026-12-26)

   Answers only with the private token from config.keys.local.php /
   config.local.php ('selfcheck_token'); without one, or with a wrong one, it
   is a plain 404. It shows no password, key, name or address: only whether each
   part the sign-in needs is there.

     GET selfcheck.php?token=…          what is there
     GET selfcheck.php?token=…&repair=1 also add missing database columns now
   ========================================================================== */
require_once __DIR__ . '/_guard.php';

$cfg   = guard_config();
$token = isset($cfg['selfcheck_token']) && is_string($cfg['selfcheck_token']) ? $cfg['selfcheck_token'] : '';
$given = is_string($_GET['token'] ?? null) ? $_GET['token'] : '';
if (strlen($token) < 24 || !hash_equals($token, $given)) {
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Not found';
    exit;
}

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Robots-Tag: noindex');

$out = ['php' => PHP_VERSION, 'curl' => function_exists('curl_init'), 'openssl' => extension_loaded('openssl')];

require_once __DIR__ . '/_phone_verify.php';
$out['whatsapp_key_present'] = pv_wa_key() !== '';
$out['code_channel']         = pv_channel();

try {
    $pdo = require __DIR__ . '/connection.php';
    require_once __DIR__ . '/_schema_check.php';
    $out['database']       = 'connected';
    $out['schema_version'] = (string) $pdo->query("SELECT meta_value FROM schema_meta WHERE meta_key = 'schema_version'")->fetchColumn();
    $missing = sx_schema_missing($pdo);
    $out['missing'] = $missing;
    if (!empty($_GET['repair']) && $missing['columns']) {
        $out['repair']  = sx_schema_add_columns($pdo, $missing);
        $out['missing'] = sx_schema_missing($pdo);
    }
    $out['complete'] = sx_schema_complete($out['missing']);
    // The two statements every sign-in runs: do they work here?
    foreach (['password sign-in' => "SELECT id, name, email, password, phone, whatsapp, role, privileges, profile_pic, two_step_at, password_temp_until FROM users LIMIT 0",
              'google sign-in'   => "SELECT id, name, email, phone, whatsapp, role, privileges, profile_pic, two_step_at, email_verified_at, disabled_at FROM users LIMIT 0"] as $what => $sql) {
        try { $pdo->query($sql); $out['queries'][$what] = 'ok'; }
        catch (PDOException $e) { $out['queries'][$what] = substr($e->getMessage(), 0, 140); }
    }
} catch (Throwable $e) {
    $out['database'] = 'failed: ' . substr($e->getMessage(), 0, 140);
}

// The one-time move to a new database (api/_install): where it stands, or how it ended.
foreach (['_install/state.json' => 'setup_running', 'data/setup-result.json' => 'setup_result'] as $f => $k) {
    $j = json_decode((string) @file_get_contents(__DIR__ . '/' . $f), true);
    if (is_array($j)) {
        $sum = ['note' => $j['note'] ?? '', 'source' => $j['source'] ?? '', 'at' => $j['at'] ?? '', 'tables_done' => 0, 'rows' => 0, 'from' => [], 'problems' => []];
        foreach ((array) ($j['tables'] ?? []) as $t => $i) {
            if (!empty($i['done'])) { $sum['tables_done']++; $sum['rows'] += (int) ($i['rows'] ?? 0); $sum['from'][$i['from'] ?? '?'] = ($sum['from'][$i['from'] ?? '?'] ?? 0) + 1; }
            if (!empty($i['error']) || !empty($i['note'])) { $sum['problems'][$t] = ($i['note'] ?? '') . ' ' . ($i['error'] ?? ''); }
        }
        $out[$k] = $sum;
    }
}
$out['setup_files_left'] = is_file(__DIR__ . '/_install/_install.php');

/** Can this server reach the two outside services? Status only; nothing is sent. */
function selfcheck_reach(string $url): string
{
    if (!function_exists('curl_init')) {
        return 'no curl';
    }
    $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_NOBODY => true, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 8, CURLOPT_CONNECTTIMEOUT => 5]);
    curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err  = curl_error($ch);
    curl_close($ch);
    return $code > 0 ? 'reached (HTTP ' . $code . ')' : 'not reached: ' . substr($err, 0, 100);
}
$out['reach'] = [
    'google sign-in check' => selfcheck_reach('https://identitytoolkit.googleapis.com/'),
    'whatsapp sender'      => selfcheck_reach('https://waba-v2.360dialog.io/'),
];

echo json_encode($out, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
