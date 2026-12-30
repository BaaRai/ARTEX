<?php
/**
 * Spectranox — production database credentials (live, set 2026-12-24).
 * Rotate the DB password and regenerate API keys after go-live, then update this file.
 * .htaccess + connection.php both block this file over HTTP.
 */

declare(strict_types=1);

return [
    // Hostinger shared hosting. If the backend cannot connect to the database,
    // change this to the panel host 'srv1279.hstgr.io'.
    'host' => 'localhost',
    'name' => 'u458275640_mywebsite',
    'user' => 'u458275640_skpspectra',
    'pass' => 'Manoj@2026##1',

    'site_url' => 'https://spectranox.in',
    'trusted_proxies' => [],

    // Sign-ups need WhatsApp (360dialog); not required for remote control.
    'whatsapp_api_key'      => '',
    'whatsapp_otp_template' => 'otp_verification',
    'whatsapp_otp_language' => 'en',
    'whatsapp_otp_shape'    => 'name_code',
    'whatsapp_reset_template' => '',
    'whatsapp_reset_language' => 'en',

    // Licence API key (Admin Center -> Create a key). Fill after the backend is up
    // so the Admin Center can manage this site and connect Firebase.
    'licence_api_base'   => '',
    'licence_api_key_id' => '',
    'licence_api_secret' => '',

    // Firebase web apiKey for project spectranox-os (enables remote control sign-in).
    'security_os_web_key' => 'AIzaSyBdXV_84N8gSU4JSvVGbU7Sb6DwuN3mtSo',
];
