<?php
declare(strict_types=1);

/* ==========================================================================
   Phone ownership by a WhatsApp code (2026-12-23)

   The code is sent as a WhatsApp template message through the 360dialog Cloud
   API (the same provider SkillsUprise uses), instead of a Firebase SMS.

   Settings, in config.local.php (never in the repository or an upload zip):

     'whatsapp_api_key'       the 360dialog API key of the sending number
     'whatsapp_otp_template'  approved template name   (default otp_verification)
     'whatsapp_otp_language'  its language code        (default en)
     'whatsapp_reset_template'  approved template for password reset links;
                              empty = links go by e-mail only
     'whatsapp_reset_language'  its language code      (default en)
     'whatsapp_otp_shape'     'name_code'  body = {{1}} name, {{2}} code  (default)
                              'code'       an AUTHENTICATION template: body {{1}}
                                           code + the copy-code button

   WhatsApp is the only way a code goes out (owner, 2026-12-23): the Firebase
   SMS it replaced refused this site. Without a key nobody can verify a number,
   so the key must be in place before an upload. The one exception is a
   developer's own computer, where the page shows the code (pv_test_mode).

   Flow:  send  -> a 6-digit code, stored hashed, 10 minutes, 5 tries
          check -> a single-use proof (stored hashed, 20 minutes)
          the endpoint that creates or updates the account consumes the proof.
   ========================================================================== */

require_once __DIR__ . '/_guard.php';

const PV_CODE_TTL_MIN  = 10;
const PV_PROOF_TTL_MIN = 20;
const PV_MAX_TRIES     = 5;

function pv_setting(string $key, string $env, string $default = ''): string
{
    $v = getenv($env);
    if (is_string($v) && $v !== '') {
        return $v;
    }
    $cfg = guard_config();
    return isset($cfg[$key]) && is_scalar($cfg[$key]) && (string) $cfg[$key] !== '' ? (string) $cfg[$key] : $default;
}

function pv_wa_key(): string
{
    return pv_setting('whatsapp_api_key', 'SPECTRANOX_WA_API_KEY');
}

/** Where messages are posted. Anything but 360dialog is accepted only on a
    local development machine and only for a loopback address (test stand-in). */
function pv_wa_endpoint(): string
{
    $real = 'https://waba-v2.360dialog.io/messages';
    $alt  = pv_setting('whatsapp_endpoint', 'SPECTRANOX_WA_ENDPOINT');
    if ($alt === '' || !guard_is_local_host()) {
        return $real;
    }
    $host = (string) parse_url($alt, PHP_URL_HOST);
    return in_array($host, ['127.0.0.1', 'localhost'], true) ? $alt : $real;
}

/** No key, and the request comes from this very computer to a local address:
    nothing can be sent, so the code is shown on the page. Never true on the
    live site, whose address is not a local one. */
function pv_test_mode(): bool
{
    return pv_wa_key() === '' && guard_is_this_computer();
}

function pv_channel(): string
{
    return pv_wa_key() !== '' || pv_test_mode() ? 'whatsapp' : 'off';
}

/** Same rule as the sign-up form: digits with an optional leading +. */
function pv_normalise(string $raw): ?string
{
    $d = preg_replace('/[^\d+]/', '', $raw);
    if ($d === null) {
        return null;
    }
    $d = '+' === substr($d, 0, 1) ? '+' . preg_replace('/\D/', '', $d) : preg_replace('/\D/', '', $d);
    $bare = ltrim((string) $d, '+');
    if (strlen($bare) < 7 || strlen($bare) > 15) {
        return null;
    }
    return (string) $d;
}

/** The number as WhatsApp wants it: country code + number, digits only.
    A bare 10-digit number is taken as Indian. */
function pv_wa_number(string $normalised): ?string
{
    $plus = '+' === substr($normalised, 0, 1);
    $d = ltrim($normalised, '+');
    if (!$plus && strlen($d) === 10) {
        $d = '91' . $d;
    } elseif (!$plus && strlen($d) === 11 && $d[0] === '0') {
        $d = '91' . substr($d, 1);
    }
    return strlen($d) >= 10 && strlen($d) <= 15 && $d[0] !== '0' ? $d : null;
}

/** A name is typed by a stranger and lands in a message from our number:
    letters, spaces, apostrophes and hyphens only, so it can never carry a link. */
function pv_safe_name(string $name): string
{
    /* Anything that looks like an address goes whole, then every dot: WhatsApp
       turns "name.tld" into a link. First two words are enough to greet by. */
    $n = preg_replace('~\S*(?://|www\.|\.[a-z]{2,})\S*~iu', ' ', $name) ?? '';
    $n = preg_replace('/[^\p{L}\p{M} \'-]+/u', ' ', $n) ?? '';
    $n = trim(preg_replace('/\s+/u', ' ', $n) ?? '');
    $n = mb_substr(implode(' ', array_slice(explode(' ', $n), 0, 2)), 0, 40);
    return $n !== '' ? $n : 'there';
}

function pv_ensure_table(PDO $pdo): void
{
    static $done = false;
    if ($done) {
        return;
    }
    $done = true;
    try {
        $pdo->exec(
            "CREATE TABLE IF NOT EXISTS phone_verification (
                id INT AUTO_INCREMENT PRIMARY KEY,
                phone VARCHAR(20) NOT NULL,
                code_hash CHAR(64) NOT NULL,
                expires_at DATETIME NOT NULL,
                attempts INT NOT NULL DEFAULT 0,
                used_at DATETIME NULL DEFAULT NULL,
                proof_hash CHAR(64) NULL DEFAULT NULL,
                verified_at DATETIME NULL DEFAULT NULL,
                consumed_at DATETIME NULL DEFAULT NULL,
                requested_ip VARCHAR(64) DEFAULT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_phone (phone, created_at),
                INDEX idx_proof (proof_hash)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        );
    } catch (PDOException $e) {
        error_log('[spectranox] phone_verification table: ' . $e->getMessage());
    }
}

function pv_code_hash(string $phone, string $code): string
{
    return hash('sha256', 'pv|' . $phone . '|' . $code);
}

/**
 * Send the code. Returns ['ok' => bool, 'http' => int, 'error' => string].
 * The key and the code are never logged.
 */
function pv_send_whatsapp(string $waNumber, string $name, string $code): array
{
    $key = pv_wa_key();
    if ($key === '') {
        return ['ok' => false, 'http' => 0, 'error' => 'not-configured'];
    }
    $template = pv_setting('whatsapp_otp_template', 'SPECTRANOX_WA_OTP_TEMPLATE', 'otp_verification');
    $language = pv_setting('whatsapp_otp_language', 'SPECTRANOX_WA_OTP_LANGUAGE', 'en');
    $shape    = pv_setting('whatsapp_otp_shape', 'SPECTRANOX_WA_OTP_SHAPE', 'name_code');
    if (!preg_match('/^[a-z0-9_]{1,512}$/', $template) || !preg_match('/^[A-Za-z_]{2,10}$/', $language)) {
        return ['ok' => false, 'http' => 0, 'error' => 'bad-template-setting'];
    }

    if ($shape === 'code') {
        $components = [
            ['type' => 'body', 'parameters' => [['type' => 'text', 'text' => $code]]],
            ['type' => 'button', 'sub_type' => 'url', 'index' => '0', 'parameters' => [['type' => 'text', 'text' => $code]]],
        ];
    } else {
        $components = [
            ['type' => 'body', 'parameters' => [
                ['type' => 'text', 'text' => pv_safe_name($name)],
                ['type' => 'text', 'text' => $code],
            ]],
        ];
    }
    return pv_wa_post($key, $waNumber, $template, $language, $components);
}

/** Send one approved template. Returns ['ok', 'http', 'error']; never logs. */
function pv_wa_post(string $key, string $waNumber, string $template, string $language, array $components): array
{
    $payload = [
        'messaging_product' => 'whatsapp',
        'recipient_type'    => 'individual',
        'to'                => $waNumber,
        'type'              => 'template',
        'template'          => ['name' => $template, 'language' => ['code' => $language], 'components' => $components],
    ];

    $ch = curl_init(pv_wa_endpoint());
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => json_encode($payload),
        CURLOPT_HTTPHEADER     => ['Content-Type: application/json', 'D360-API-KEY: ' . $key],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 20,
        CURLOPT_CONNECTTIMEOUT => 8,
        CURLOPT_FOLLOWLOCATION => false,
    ]);
    $body = curl_exec($ch);
    $http = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $cerr = curl_errno($ch);
    curl_close($ch);

    if ($cerr !== 0 || $http < 200 || $http >= 300) {
        $why = 'http-' . $http;
        if (is_string($body)) {
            $j = json_decode($body, true);
            $c = $j['error']['code'] ?? ($j['meta']['http_code'] ?? null);
            if (is_scalar($c)) {
                $why .= '/' . preg_replace('/[^0-9A-Za-z_-]/', '', (string) $c);
            }
        }
        return ['ok' => false, 'http' => $http, 'error' => $cerr !== 0 ? 'network-' . $cerr : $why];
    }
    return ['ok' => true, 'http' => $http, 'error' => ''];
}

/**
 * A password reset link: body {{1}} = name, and a button whose address is
 * https://spectranox.in/reset-password?token={{1}}. The site address is fixed
 * in the approved template, so a message can never point anywhere else.
 */
function pv_send_reset_link(string $waNumber, string $name, string $token): array
{
    $key      = pv_wa_key();
    $template = pv_setting('whatsapp_reset_template', 'SPECTRANOX_WA_RESET_TEMPLATE');
    $language = pv_setting('whatsapp_reset_language', 'SPECTRANOX_WA_RESET_LANGUAGE', 'en');
    if ($key === '' || $template === '') {
        return ['ok' => false, 'http' => 0, 'error' => 'not-configured'];
    }
    if (!preg_match('/^[a-z0-9_]{1,512}$/', $template) || !preg_match('/^[A-Za-z_]{2,10}$/', $language)) {
        return ['ok' => false, 'http' => 0, 'error' => 'bad-template-setting'];
    }
    return pv_wa_post($key, $waNumber, $template, $language, [
        ['type' => 'body', 'parameters' => [['type' => 'text', 'text' => pv_safe_name($name)]]],
        ['type' => 'button', 'sub_type' => 'url', 'index' => '0', 'parameters' => [['type' => 'text', 'text' => $token]]],
    ]);
}

/**
 * True once, for a proof issued for exactly this number within the last
 * PV_PROOF_TTL_MIN minutes. The proof is spent by the call.
 */
function pv_consume_proof(PDO $pdo, string $proof, string $phoneNormalised): bool
{
    if (!preg_match('/^[a-f0-9]{48}$/', $proof)) {
        return false;
    }
    pv_ensure_table($pdo);
    $st = $pdo->prepare(
        "UPDATE phone_verification SET consumed_at = NOW()
         WHERE proof_hash = :h AND phone = :p AND consumed_at IS NULL
           AND verified_at > (NOW() - INTERVAL " . PV_PROOF_TTL_MIN . " MINUTE)"
    );
    $st->execute([':h' => hash('sha256', $proof), ':p' => $phoneNormalised]);
    return $st->rowCount() === 1;
}
