<?php
declare(strict_types=1);

/* Two-step sign-in for one's own account. 2026-12-24.
     GET                      is it on, how many spare codes are left
     POST action=start        a new secret for the authenticator app (not on yet)
     POST action=confirm      code -> on; answers with ten spare codes, shown once
     POST action=off          code -> off */

require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_two_step.php';
guard_cors(['GET', 'POST']);
$pdo  = require __DIR__ . '/connection.php';
$user = guard_require_session($pdo);
$uid  = (int) $user['id'];

$st = $pdo->prepare('SELECT two_step_secret, two_step_at, two_step_backup, session_created_at > NOW() - INTERVAL 15 MINUTE AS fresh FROM users WHERE id = :i');
$st->execute([':i' => $uid]);
$me = $st->fetch(PDO::FETCH_ASSOC);

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
    guard_ok(['on' => $me['two_step_at'] !== null, 'since' => $me['two_step_at'], 'spare_left' => count(json_decode((string) $me['two_step_backup'], true) ?: []),
        'needed' => !empty($user['two_step_needed'])]);
}
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    guard_fail(405, 'Method not allowed.');
}
guard_rate_limit($pdo, 'two-step', 20, 600);
$body = guard_body();
$code = guard_str($body['code'] ?? '', 20);

switch (guard_str($body['action'] ?? '', 12)) {
    case 'start':
        if ($me['two_step_at'] !== null) {
            guard_fail(409, 'Two-step sign-in is already on.');
        }
        // A session left open on somebody's desk must not be able to lock its owner out.
        if (!$me['fresh']) {
            guard_json(403, ['success' => false, 'code' => 'sign_in_again', 'message' => 'Please confirm it is you first.']);
        }
        $secret = ts_new_secret();
        $pdo->prepare('UPDATE users SET two_step_secret = :s, two_step_last = NULL WHERE id = :i AND two_step_at IS NULL')->execute([':s' => $secret, ':i' => $uid]);
        guard_ok(['secret' => $secret, 'link' => 'otpauth://totp/' . rawurlencode('Spectranox:' . $user['email']) . '?secret=' . $secret . '&issuer=Spectranox']);

    case 'confirm':
        if ($me['two_step_at'] !== null || !$me['two_step_secret']) {
            guard_fail(409, 'Start again, please.');
        }
        $step = ts_step((string) $me['two_step_secret'], (string) preg_replace('/\D/', '', $code));
        if ($step === null) {
            guard_fail(422, 'That code is not right. Use the newest code in your app, and check that your phone sets its time by itself.');
        }
        $spare = [];
        for ($i = 0; $i < 10; $i++) {
            $spare[] = bin2hex(random_bytes(5));
        }
        $pdo->prepare('UPDATE users SET two_step_at = NOW(), two_step_last = :l, two_step_backup = :b WHERE id = :i AND two_step_at IS NULL')
            ->execute([':l' => $step, ':b' => json_encode(array_map(static fn ($c) => hash('sha256', $uid . '|' . $c), $spare)), ':i' => $uid]);
        guard_log($pdo, $user, 'two_step.on', ['category' => 'security', 'level' => 'notice', 'target' => ['user', $uid], 'summary' => 'Turned on two-step sign-in']);
        guard_ok(['on' => true, 'spare' => array_map(static fn ($c) => substr($c, 0, 5) . '-' . substr($c, 5), $spare)]);

    case 'off':
        $bucket = 'login-code|' . $uid;
        if (guard_rate_exceeded($pdo, $bucket, 6, 900)) {
            guard_fail(429, 'Too many wrong codes. Please wait 15 minutes.');
        }
        guard_rate_record($pdo, $bucket);
        if (ts_check($pdo, $uid, $code) === null) {
            guard_log($pdo, $user, 'two_step.wrong', ['category' => 'security', 'level' => 'warning', 'target' => ['user', $uid], 'summary' => 'Wrong code while turning off two-step sign-in']);
            guard_fail(422, 'That code is not right.');
        }
        $pdo->prepare('UPDATE users SET two_step_secret = NULL, two_step_at = NULL, two_step_last = NULL, two_step_backup = NULL WHERE id = :i')->execute([':i' => $uid]);
        guard_log($pdo, $user, 'two_step.off', ['category' => 'security', 'level' => 'warning', 'target' => ['user', $uid], 'summary' => 'Turned off two-step sign-in']);
        guard_ok(['on' => false]);
}
guard_fail(400, 'Unknown action.');
