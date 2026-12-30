<?php
/**
 * Spectranox — production database credentials.
 *
 * HOW TO USE
 *   1. Copy this file next to it as  config.local.php
 *   2. Fill in the four values from your hosting control panel
 *   3. Upload only config.local.php  (this example file is harmless either way)
 *
 * config.local.php is not in the repository and is not part of the upload
 * bundle, so re-uploading the api folder will never overwrite it. .htaccess
 * denies both files over HTTP.
 *
 * If your host injects credentials as environment variables instead, set
 * SPECTRANOX_DB_HOST / _USER / _PASS / _NAME and skip this file — the
 * environment takes precedence.
 */

declare(strict_types=1);

return [
    // Usually 'localhost' on shared hosting, even when the panel shows a hostname.
    'host' => 'localhost',

    // On cPanel/Hostinger these are normally prefixed with your account name,
    // e.g. u123456789_spectranox.
    'name' => 'CHANGE_ME_database_name',
    'user' => 'CHANGE_ME_database_user',
    'pass' => 'CHANGE_ME_database_password',

    // The public address of the site (scheme + host, no path, no trailing
    // slash). Password-reset emails link here. The link is never built from
    // the Host header of the request; without this setting it falls back to
    // https://spectranox.in (or the local dev address on a local machine).
    'site_url' => 'https://spectranox.in',

    // Reverse proxies / CDN in front of PHP whose X-Forwarded-For and
    // CF-Connecting-IP headers may be believed for the visitor's address
    // (rate limits, activity log, analytics). IPs or CIDR ranges. Leave empty
    // unless REMOTE_ADDR really is a proxy you run or pay for: with an empty
    // list those headers are ignored, because any visitor can send them.
    // 'trusted_proxies' => ['173.245.48.0/20', '103.21.244.0/22'],
    'trusted_proxies' => [],

    // Phone verification by a WhatsApp code (360dialog). With the key empty
    // nobody can verify a phone number, so new accounts cannot be made. The template must be an
    // approved template of the number this key belongs to.
    //   shape 'name_code': body {{1}} = name, {{2}} = code
    //   shape 'code'     : an AUTHENTICATION template (code + copy-code button)
    'whatsapp_api_key'      => '',
    'whatsapp_otp_template' => 'otp_verification',
    'whatsapp_otp_language' => 'en',
    'whatsapp_otp_shape'    => 'name_code',
    // Password reset links on WhatsApp, to the account's verified number.
    // Empty = e-mail only. Create this template (category Utility) and wait
    // for its approval:
    //   Body:   Hi {{1}}, someone asked to reset your Spectranox password. If it
    //           was you, tap the button within 60 minutes. If not, ignore this message.
    //   Button: Visit website, "Reset password", dynamic address
    //           https://spectranox.in/reset-password?token={{1}}
    'whatsapp_reset_template' => '',
    'whatsapp_reset_language' => 'en',

    // Spectranox Security OS licences. The administrator creates the key in
    // the Admin Center (Website, Create a key); the secret is shown once.
    // With any of the three empty the licence page stays switched off.
    'licence_api_base'   => '',   // https://...
    'licence_api_key_id' => '',   // sk-...
    'licence_api_secret' => '',

    // Remote control of a person's own Security OS laptops, from the portal.
    // The apiKey of a web app in the Firebase project spectranox-os (Project
    // settings, General, Your apps). Empty = "not available yet". Fill it in
    // only after the new database rules are published. In Google Cloud limit
    // the key by API (Identity Toolkit, Token Service), not by website address:
    // the page runs in a sealed frame that sends no address.
    'security_os_web_key' => '',
];
