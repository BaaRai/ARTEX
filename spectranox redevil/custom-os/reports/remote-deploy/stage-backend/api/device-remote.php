<?php
declare(strict_types=1);

/* A Security OS laptop asks for its sign-in to remote control.

   POST {key_hash, machine, token}   (also with /device/v1/remote/token after the file name)
     200 {ok: true, uid, id_token, expires, db}
     200 {ok: false, reason: no_account | off | blocked | unavailable}
     4xx {error: {code, message}}    bad_request, proof_failed, not_activated, throttled

   No person is signed in here: the laptop proves its licence with "token", a
   code made from the licence key. See le_remote_device(). The answer signs the
   laptop in, so it is never logged or kept. */

require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_licence_engine.php';
guard_cors(['POST']);
header('Cache-Control: no-store, private');

function dr_no(int $status, string $code, string $message): never
{
    guard_json($status, ['error' => ['code' => $code, 'message' => $message]]);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    dr_no(405, 'bad_request', 'Method not allowed.');
}
if (!in_array((string) ($_SERVER['PATH_INFO'] ?? ''), ['', '/', '/remote/token', '/device/v1/remote/token'], true)) {
    dr_no(404, 'not_found', 'Not found.');
}
$in   = json_decode((string) file_get_contents('php://input', false, null, 0, 4096), true);
$pick = static fn (string $k, int $n): string => is_array($in) && is_string($in[$k] ?? null) && preg_match('/^[0-9a-f]{' . $n . '}$/D', $in[$k]) ? $in[$k] : '';
[$hash, $machine, $proof] = [$pick('key_hash', 32), $pick('machine', 24), $pick('token', 64)];
if ($hash === '' || $machine === '') {
    dr_no(400, 'bad_request', 'The request did not name a licence and a device.');
}

try {
    $pdo = require __DIR__ . '/connection.php';
    /* Counted per laptop first: a refused laptop keeps asking, and must not shut
       out the others behind the same address. */
    $ip   = guard_client_ip();
    $mine = 'os-remote|' . $hash . '|' . $machine;
    if (guard_rate_exceeded($pdo, $mine, 20, 300) || guard_rate_exceeded($pdo, 'os-remote-ip|' . $ip, 1000, 300)) {
        header('Retry-After: 300');
        dr_no(429, 'throttled', 'Too many requests. Try again in 5 minutes.');
    }
    guard_rate_record($pdo, $mine);
    guard_rate_record($pdo, 'os-remote-ip|' . $ip);
    if (random_int(1, 50) === 1) {
        $pdo->exec('DELETE FROM rate_limit WHERE created_at < (NOW() - INTERVAL 1 DAY)');
    }
    $out = le_remote_device($pdo, $hash, $machine, $proof);
    if ($out['ok'] && !guard_rate_exceeded($pdo, 'os-remote-day|' . $hash . '|' . $machine, 1, 86400)) {
        guard_rate_record($pdo, 'os-remote-day|' . $hash . '|' . $machine);
        guard_log($pdo, null, 'licence.remote_laptop', ['category' => 'security', 'target' => ['user', substr($out['uid'], 5)], 'summary' => 'A laptop connected to remote control']);
    }
    guard_json(200, $out);
} catch (LeError $e) {
    if ($e->slug === 'proof_failed') {
        // The proof has 256 bits, so it cannot be guessed; only the log needs a limit.
        $seen = 'os-remote-refused|' . $ip;
        if (!guard_rate_exceeded($pdo, $seen, 3, 3600)) {
            guard_rate_record($pdo, $seen);
            guard_log($pdo, null, 'licence.remote_refused', ['category' => 'security', 'level' => 'warning', 'summary' => 'A laptop could not prove its licence for remote control']);
        }
    }
    if (in_array($e->slug, ['proof_failed', 'not_activated'], true)) {
        dr_no($e->status, $e->slug, $e->getMessage());
    }
    error_log('[spectranox] remote control: ' . $e->getMessage());
    guard_json(200, ['ok' => false, 'reason' => 'unavailable']);
} catch (Throwable $e) {
    error_log('[spectranox] remote control: ' . $e->getMessage());
    guard_json(200, ['ok' => false, 'reason' => 'unavailable']);
}
