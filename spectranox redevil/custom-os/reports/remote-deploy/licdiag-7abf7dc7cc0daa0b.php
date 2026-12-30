<?php
declare(strict_types=1);
/* READ-ONLY licence-server diagnostic. Upload to public_html/api/, open once with ?s=SECRET,
   then DELETE it. It changes nothing; it only reports why issuing is blocked. */
$secret = '7abf7dc7cc0daa0b';
if ((string) ($_GET['s'] ?? '') !== $secret) { http_response_code(404); exit; }
require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_licence_engine.php';
require_once __DIR__ . '/_licence_api.php';
header('Content-Type: application/json');
try {
    $pdo = require __DIR__ . '/connection.php';
    $cfg = guard_config();
    $envBase = getenv('SPECTRANOX_LICENCE_BASE');
    $proxy = lic_config() !== null;                 // TRUE blocks the built-in issuer
    $out = [
        'blocks_issue'           => $proxy || !le_ready($pdo),
        'reason'                 => $proxy ? 'proxy_mode (licence_api_* set)' : (!le_ready($pdo) ? 'engine_not_ready' : 'none - issuing should work'),
        'own_server'             => !$proxy,
        'le_ready'               => le_ready($pdo),
        'web_key'                => le_web_key() === '' ? 'empty' : 'set',
        'licence_api_base_config'=> array_key_exists('licence_api_base', $cfg) ? ($cfg['licence_api_base'] === '' ? 'empty' : 'SET: ' . preg_replace('#(?<=://)[^/]*#', 'HOST', (string) $cfg['licence_api_base'])) : 'absent',
        'licence_api_base_env'   => (is_string($envBase) && $envBase !== '') ? 'SET' : 'empty',
        'status'                 => le_status($pdo),
    ];
    echo json_encode($out, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode(['error' => 'diag_failed', 'class' => get_class($e)]);
}
