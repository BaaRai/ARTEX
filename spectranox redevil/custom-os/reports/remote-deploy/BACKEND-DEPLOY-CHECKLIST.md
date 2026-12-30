# Spectranox API backend — deploy checklist (so remote control works live)

For the website session. Goal: the `spectranox-api` backend + its MySQL database run live on
spectranox.in, so `https://spectranox.in/api/device-remote.php` answers (not 500/404) and the laptop
can sign in to remote control.

Repo: `D:\newprojects\spectranoxs-7-8-26\spectranox-api`. **Only the `api/` folder is deployed** (the
repo-root `.htaccess` is dev-only — do not upload it).

## Why it's broken right now
The deploy zip was extracted into `public_html` root, so `device-remote.php` / `remote-page.php` sit at
the web root and return **HTTP 500** — they `require _guard.php / _licence_engine.php / connection.php`,
and that backend + its database are not on the server. The whole `api/` backend has to be deployed.

## 0. Remove the misplaced files
In `public_html`, delete `device-remote.php`, `remote-page.php`, the `remote-web/` folder and
`DEPLOY.txt`. They belong under `public_html/api/`, not at the root.

## 1. MySQL database (hPanel → Databases → MySQL Databases)
1. Create an **empty** database and a user (Hostinger prefixes both, e.g. `u123456789_spectranox`). Give
   the user **ALL privileges** on it — it must be able to CREATE tables.
2. **No SQL import needed — do NOT import `schema.sql`.** The backend builds its own schema on the first
   request: `connection.php` creates all ~39 tables (including `licence_engine`, `licence`, `rate_limit`,
   `activity_log`) when it finds an empty database, then records the version in `schema_meta`.
   (`api/schema.sql` is a partial legacy dump — it is missing `licence_engine` and others — so importing
   it is both unnecessary and incomplete.)

## 2. Upload the backend
1. Upload the repo's **`api/` folder** into `public_html` so the files land at `public_html/api/*.php`
   (URL `https://spectranox.in/api/...`). The included `device-remote.php` and `remote-page.php` (same
   as the ones I sent) go here too, plus `remote-web/index.html`.
2. Leave the repo-root `.htaccess` OUT (it is `Require local`, development only). `connection.php`
   already blocks direct web access to itself, so Hostinger ignoring `.htaccess` is fine.
3. Make sure `public_html/api/` is **writable by PHP** — the licence engine writes one vault file there
   the first time you connect Firebase (step 4).

## 3. config.local.php (database + web key)
1. In `public_html/api/`, copy `config.local.example.php` → **`config.local.php`**.
2. Fill in from step 1: `host` = `localhost`, `name` / `user` / `pass` = the MySQL database you made.
3. `site_url` = `https://spectranox.in`.
4. `security_os_web_key` = the Firebase **web apiKey** — value `apiKey` in
   `C:\SpectranoxOS-Build\keys\firebase-web.json` (starts `AIza…`). Remote control shows
   "not available yet" while this is empty.
5. `licence_api_base` / `licence_api_key_id` / `licence_api_secret` = generate a key in the **Admin
   Center** (Website → Create a key; the secret is shown once) and paste all three. Needed so the Admin
   Center can manage this live backend.
6. (`whatsapp_*` only matters for new sign-ups, not remote control — leave as is for now.)

## 4. Connect Firebase to the backend (Admin Center → the live site)
1. Point the Admin Center at the live backend (its licence API base = `https://spectranox.in/api/…`,
   with the key id/secret from step 3.5).
2. In the Admin Center, **connect the Firebase project**: upload the service-account file
   `C:\SpectranoxOS-Build\keys\service-account.json`. The backend stores it **encrypted** in
   `licence_engine.service_box` and creates its vault file in `api/`. After this, `le_ready()` is true
   and `le_remote()` can mint the user's sign-in token. (If it reports it cannot write the vault, fix
   the `api/` folder's write permission from step 2.3.)

## 5. Verify (ping me — I can do this part and confirm)
- `POST https://spectranox.in/api/device-remote.php` with `{}` → should return JSON
  `{"error":{"code":"bad_request",…}}` (a clean 400), **not** 500. That proves the backend + DB load.
- `GET https://spectranox.in/api/remote-page.php` → returns the page HTML (not 500). Opened while signed
  in on the website, it injects `window.SPX_REMOTE` and shows your devices.
- `GET https://spectranox.in/api/login.php` (and other endpoints) respond instead of 404.

## 6. Then it's live
The vendor side is already done and needs no change: the signed config points `endpoints.remote` at
`https://spectranox.in/api/device-remote.php` with `remote.enabled = true`, and the Firebase database
rules are published. So once `/api/` answers, tell me — I verify the endpoint, re-point `endpoints.remote`
only if the final URL differs, and run the end-to-end test (turn remote on at a test laptop → it shows
online on the page → send a command → Allow/Deny on both ends).

Reference: `docs/REMOTE-CONTROL-LIVE-SETUP.md`, `live-build/security/REMOTE-CONTROL.md`.
