<?php
declare(strict_types=1);

/* ==========================================================================
   Spectranox Security OS licences (2026-12-23)

   The website never holds licences. It asks the Admin Center, server to
   server, about the one person who is signed in on this request, and signs
   each request with a key the administrator created there. The contract is
   SITE-API.md of the Security OS project.

   Settings, in config.local.php (never in the repository or an upload zip):

     'licence_api_base'    the Admin Center's address, https://...
     'licence_api_key_id'  sk-...
     'licence_api_secret'  shown once when the key is created

   Without all three the website is its own licence server: see
   _licence_engine.php. Editions and orders are open from the start; keys can
   be given out once a super admin has connected the licence database.

   Never log, store, e-mail or put in a URL: the secret or a full licence key.
   ========================================================================== */

require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_licence_engine.php';

function lic_setting(string $key, string $env): string
{
    $v = getenv($env);
    if (is_string($v) && $v !== '') {
        return $v;
    }
    $cfg = guard_config();
    return isset($cfg[$key]) && is_scalar($cfg[$key]) ? trim((string) $cfg[$key]) : '';
}

/** [base, key id, secret], or null when the feature is not set up. */
function lic_config(): ?array
{
    $base   = rtrim(lic_setting('licence_api_base', 'SPECTRANOX_LICENCE_BASE'), '/');
    $keyId  = lic_setting('licence_api_key_id', 'SPECTRANOX_LICENCE_KEY_ID');
    $secret = lic_setting('licence_api_secret', 'SPECTRANOX_LICENCE_SECRET');
    if ($base === '' || $keyId === '' || $secret === '') {
        return null;
    }
    $scheme = strtolower((string) parse_url($base, PHP_URL_SCHEME));
    $host   = strtolower((string) parse_url($base, PHP_URL_HOST));
    /* Licence keys travel in the answers: plain http is accepted only for the
       local trial, on this machine. */
    $localTrial = $scheme === 'http' && in_array($host, ['127.0.0.1', 'localhost'], true) && guard_is_local_host();
    if ($host === '' || ($scheme !== 'https' && !$localTrial)) {
        error_log('[spectranox] licence_api_base must be an https address');
        return null;
    }
    return [$base, $keyId, $secret];
}

/** Can keys be given out now: by an Admin Center, or by the website itself. */
function lic_keys_on(PDO $pdo): bool
{
    return lic_config() !== null || le_ready($pdo);
}

/**
 * One call. Returns [status, answer]; status 0 = could not reach it.
 */
function lic_call(PDO $pdo, string $name, array $body = []): array
{
    $cfg = lic_config();
    if ($cfg === null) {
        return le_call($pdo, $name, $body);
    }
    [$base, $keyId, $secret] = $cfg;
    $path  = '/site/v1/' . $name;
    $json  = json_encode($body === [] ? new stdClass() : $body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    $stamp = (string) time();
    $nonce = rtrim(strtr(base64_encode(random_bytes(18)), '+/', '-_'), '=');
    $sig   = hash_hmac('sha256', "$stamp.$nonce.POST.$path.$json", $secret);

    $ch = curl_init($base . $path);
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $json,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 15,
        CURLOPT_CONNECTTIMEOUT => 6,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_HTTPHEADER     => [
            'Content-Type: application/json',
            'X-Spectranox-Key: ' . $keyId,
            'X-Spectranox-Timestamp: ' . $stamp,
            'X-Spectranox-Nonce: ' . $nonce,
            'X-Spectranox-Signature: sha256=' . $sig,
        ],
    ]);
    $text   = curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    $answer = json_decode(is_string($text) ? $text : '', true);
    if (!is_array($answer)) {
        return [0, []];
    }
    return [$status, $answer];
}

/**
 * What the website vouches for about the signed-in person. Only facts this
 * database recorded: a phone or an e-mail counts as verified only with the
 * time it was proven. Times are read as epoch seconds by the database's own
 * clock, so its timezone does not matter.
 * $signedAt: when a laptop session began. It has its own start; the time of a
 * sign-in on another device says nothing about it.
 */
function lic_person(PDO $pdo, int $userId, ?int $signedAt = null): ?array
{
    $st = $pdo->prepare(
        "SELECT id, name, email, phone,
                UNIX_TIMESTAMP(contact_verified_at) AS phone_at,
                UNIX_TIMESTAMP(email_verified_at)   AS email_at,
                UNIX_TIMESTAMP(session_created_at)  AS signed_at
         FROM users WHERE id = :id AND disabled_at IS NULL"
    );
    $st->execute([':id' => $userId]);
    $u = $st->fetch(PDO::FETCH_ASSOC);
    if ($u && $signedAt !== null) {
        $u['signed_at'] = $signedAt;
    }
    if (!$u || empty($u['signed_at'])) {
        return null;
    }
    $iso = static fn ($epoch): string => gmdate('Y-m-d\TH:i:s\Z', min((int) $epoch, time()));

    $person = ['id' => (string) $u['id'], 'signed_in_at' => $iso($u['signed_at'])];
    $phone  = trim((string) $u['phone']);
    if ($phone !== '' && !empty($u['phone_at'])) {
        // Same reading of a number as the one the code was sent to.
        require_once __DIR__ . '/_phone_verify.php';
        $norm = pv_normalise($phone);
        $wa   = $norm !== null ? pv_wa_number($norm) : null;
        if ($wa !== null) {
            $person['phone'] = '+' . $wa;
            $person['phone_verified_at'] = $iso($u['phone_at']);
        }
    }
    if (!empty($u['email'])) {
        $person['email'] = (string) $u['email'];
        $person['email_verified'] = !empty($u['email_at']);
    }
    return ['person' => $person, 'name' => (string) $u['name']];
}

/* --------------------------------------------------------------------------
   Profile picture. The website's own copy is the one people change; the
   Admin Center gets each change, for its administrators to see.
   users.pic_synced remembers what it last got: the file's sha256, 'none'
   after a removal, NULL when it never got one.
   -------------------------------------------------------------------------- */

/** ['wanted' => marker, 'file' => path or null, 'pending' => bool]. */
function lic_picture_state(PDO $pdo, int $userId): array
{
    $st = $pdo->prepare('SELECT profile_pic, pic_synced FROM users WHERE id = :id');
    $st->execute([':id' => $userId]);
    $row  = $st->fetch(PDO::FETCH_ASSOC) ?: [];
    $file = null;
    // Only a file this site saved itself: never an address, never another folder.
    if (preg_match('#^api/usersdp/(dp_[A-Za-z0-9_.-]+)$#', (string) ($row['profile_pic'] ?? ''), $m) && is_file(__DIR__ . '/usersdp/' . $m[1])) {
        $file = __DIR__ . '/usersdp/' . $m[1];
    }
    $synced = $row['pic_synced'] ?? null;
    $wanted = $file !== null ? (string) hash_file('sha256', $file) : 'none';
    return ['wanted' => $wanted, 'file' => $file, 'pending' => $file === null ? !in_array($synced, [null, 'none'], true) : $synced !== $wanted];
}

/** 'done', 'later' (try again another time) or 'resize' (the page must make it smaller first). */
function lic_picture_sync(PDO $pdo, array $user, array $person): string
{
    $s = lic_picture_state($pdo, (int) $user['id']);
    if (!$s['pending']) {
        return 'done';
    }
    $image = null;
    if ($s['file'] !== null) {
        $size = @getimagesize($s['file']);
        if (!$size || !in_array($size[2], [IMAGETYPE_JPEG, IMAGETYPE_PNG], true) || min($size[0], $size[1]) < 32
            || max($size[0], $size[1]) > 1024 || (int) filesize($s['file']) > 300 * 1024) {
            return 'resize';
        }
        $image = base64_encode((string) file_get_contents($s['file']));
    }
    [$status, $answer] = lic_call($pdo, 'picture', $person + ['image' => $image]);
    $code = is_scalar($answer['error']['code'] ?? null) ? (string) $answer['error']['code'] : '';
    if ($status !== 200) {
        // no_account: made when they first open Security OS. no_file_store: the console is not set up for pictures yet.
        if (!in_array($code, ['no_account', 'no_file_store'], true)) {
            guard_log($pdo, $user, 'licence.picture_error', [
                'category' => 'system', 'level' => 'warning',
                'summary'  => 'Profile picture was not taken by the licence service (' . ($status ?: 'no answer') . ($code !== '' ? ' ' . preg_replace('/[^a-z0-9_]/', '', $code) : '') . ')',
            ]);
        }
        if ($code !== 'bad_picture') {
            return 'later';
        }
        // Refused for what it is: sending the same file again cannot help.
    }
    $pdo->prepare('UPDATE users SET pic_synced = :s WHERE id = :id')->execute([':s' => $s['wanted'], ':id' => $user['id']]);
    return 'done';
}
