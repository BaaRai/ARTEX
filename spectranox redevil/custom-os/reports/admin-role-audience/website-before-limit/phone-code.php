<?php
declare(strict_types=1);

/* GET                              -> { channel: 'whatsapp' | 'off', way } (see _codes.php)
   POST {action:'send',  phone, name?}  -> a code goes out on WhatsApp
   POST {action:'check', phone, code}   -> { phone_proof } for the next step
   See _phone_verify.php. */

require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_codes.php';
guard_cors(['GET', 'POST']);

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
    header('Cache-Control: no-store');
    $pdo = require __DIR__ . '/connection.php';
    guard_ok(['channel' => code_by_whatsapp($pdo) ? pv_channel() : 'off', 'way' => code_way($pdo)]);
}
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    guard_fail(405, 'Method not allowed.');
}

$body   = guard_body();
$action = guard_str($body['action'] ?? '', 20);
$phone  = pv_normalise(guard_str($body['phone'] ?? '', 40));
if ($phone === null) {
    guard_fail(422, 'Enter a valid phone number, including the country code.');
}
$pdo = require __DIR__ . '/connection.php';
// A licence always needs a proven number, so a signed-in person can still ask for a code.
if (pv_channel() !== 'whatsapp' || (!code_by_whatsapp($pdo) && guard_user($pdo) === null)) {
    guard_fail(503, 'We cannot send WhatsApp codes right now. Please write to us and we will help you.');
}

try {

    if ($action === 'send') {
        $wa = pv_wa_number($phone);
        if ($wa === null) {
            guard_fail(422, 'Enter your WhatsApp number with its country code, for example +91 98765 43210.');
        }
        guard_rate_limit($pdo, 'phone-code-send', 6, 900);
        // Per number as well, so one phone cannot be flooded from many addresses.
        $numKey = hash('sha256', $wa);
        if (guard_rate_exceeded($pdo, 'phone-code-num|' . $numKey, 3, 900)
            || guard_rate_exceeded($pdo, 'phone-code-day|' . $numKey, 8, 86400)) {
            header('Retry-After: 900');
            guard_fail(429, 'A code was sent to this number several times already. Check WhatsApp or wait a few minutes.');
        }
        guard_rate_record($pdo, 'phone-code-num|' . $numKey);
        guard_rate_record($pdo, 'phone-code-day|' . $numKey);

        $code = code_new();
        $sent = pv_test_mode() ? ['ok' => true, 'http' => 0, 'error' => ''] : pv_send_whatsapp($wa, guard_str($body['name'] ?? '', 100), $code);
        if (!$sent['ok']) {
            guard_log($pdo, null, 'phone.code_send_failed', [
                'category' => 'auth', 'level' => 'warning',
                'summary'  => 'WhatsApp code could not be sent (' . $sent['error'] . ')',
                'meta'     => ['number_end' => substr($wa, -4)],
            ]);
            guard_fail(502, 'We could not send the code on WhatsApp. Check that this number is on WhatsApp and try again.');
        }
        code_store($pdo, $phone, $code);
        guard_log($pdo, null, 'phone.code_sent', [
            'category' => 'auth',
            'summary'  => 'Phone verification code sent on WhatsApp',
            'meta'     => ['number_end' => substr($wa, -4)],
        ]);
        guard_ok(['message' => 'We sent a 6-digit code on WhatsApp.', 'expires_in' => PV_CODE_TTL_MIN * 60] + (pv_test_mode() ? ['test_code' => $code] : []));
    }

    if ($action === 'check') {
        $code = preg_replace('/\D/', '', guard_str($body['code'] ?? '', 12)) ?? '';
        if (strlen($code) !== 6) {
            guard_fail(422, 'Enter the 6-digit code we sent on WhatsApp.');
        }
        guard_rate_limit($pdo, 'phone-code-check', 20, 900);
        $try = code_try($pdo, $phone, $code);
        if (!$try['id']) {
            guard_fail(410, 'That code has expired. Request a new one and try again.');
        }
        if (!$try['right']) {
            guard_log($pdo, null, 'phone.code_wrong', [
                'category' => 'auth', 'level' => 'warning',
                'summary'  => 'Phone verification: wrong code',
                'meta'     => ['number_end' => substr($phone, -4)],
            ]);
            guard_fail(422, $try['left'] > 0
                ? 'That code is not right. Check WhatsApp and try again.'
                : 'That code is not right, and no tries are left. Request a new code.');
        }
        $proof = code_proof($pdo, $try['id']);
        if ($proof === null) {
            guard_fail(410, 'That code was used already. Request a new one and try again.');
        }
        guard_ok(['phone_proof' => $proof]);
    }

    guard_fail(400, 'Unknown action.');
} catch (Throwable $e) {
    guard_fail(500, 'Could not verify the number. Please try again.', $e);
}
