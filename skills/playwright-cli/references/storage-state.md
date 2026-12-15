# Manajemen penyimpanan

Kelola cookie, localStorage, sessionStorage, dan status penyimpanan browser.

## Status penyimpanan

Simpan dan pulihkan status browser lengkap termasuk cookie dan penyimpanan.

### Simpan status penyimpanan

```bash
# Save to auto-generated filename (storage-state-{timestamp}.json)
playwright-cli state-save

# Save to specific filename
playwright-cli state-save my-auth-state.json
```

### Pulihkan status penyimpanan

```bash
# Load storage state from file
playwright-cli state-load my-auth-state.json

# Reload page to apply cookies
playwright-cli open https://example.com
```

### Format file status penyimpanan

File yang disimpan berisi:

```json
{
  "cookies": [
    {
      "name": "session_id",
      "value": "abc123",
      "domain": "example.com",
      "path": "/",
      "expires": 1893456000,
      "httpOnly": true,
      "secure": true,
      "sameSite": "Lax"
    }
  ],
  "origins": [
    {
      "origin": "https://example.com",
      "localStorage": [
        { "name": "theme", "value": "dark" },
        { "name": "user_id", "value": "12345" }
      ]
    }
  ]
}
```

## Cookie

### Daftar semua cookie

```bash
playwright-cli cookie-list
```

### Filter cookie berdasarkan domain

```bash
playwright-cli cookie-list --domain=example.com
```

### Filter cookie berdasarkan path

```bash
playwright-cli cookie-list --path=/api
```

### Ambil cookie tertentu

```bash
playwright-cli cookie-get session_id
```

### Tetapkan cookie

```bash
# Basic cookie
playwright-cli cookie-set session abc123

# Cookie with options
playwright-cli cookie-set session abc123 --domain=example.com --path=/ --httpOnly --secure --sameSite=Lax

# Cookie with expiration (Unix timestamp)
playwright-cli cookie-set remember_me token123 --expires=1893456000
```

### Hapus cookie

```bash
playwright-cli cookie-delete session_id
```

### Bersihkan semua cookie

```bash
playwright-cli cookie-clear
```

### Lanjutan: beberapa cookie atau opsi khusus

Untuk skenario kompleks seperti menambahkan beberapa cookie sekaligus, gunakan `run-code`:

```bash
playwright-cli run-code "async page => {
  await page.context().addCookies([
    { name: 'session_id', value: 'sess_abc123', domain: 'example.com', path: '/', httpOnly: true },
    { name: 'preferences', value: JSON.stringify({ theme: 'dark' }), domain: 'example.com', path: '/' }
  ]);
}"
```

## Penyimpanan lokal

### Daftar semua item localStorage

```bash
playwright-cli localstorage-list
```

### Ambil nilai tunggal

```bash
playwright-cli localstorage-get token
```

### Tetapkan nilai

```bash
playwright-cli localstorage-set theme dark
```

### Tetapkan nilai JSON

```bash
playwright-cli localstorage-set user_settings '{"theme":"dark","language":"en"}'
```

### Hapus item tunggal

```bash
playwright-cli localstorage-delete token
```

### Bersihkan semua localStorage

```bash
playwright-cli localstorage-clear
```

### Lanjutan: beberapa operasi

Untuk skenario kompleks seperti menetapkan beberapa nilai sekaligus, gunakan `run-code`:

```bash
playwright-cli run-code "async page => {
  await page.evaluate(() => {
    localStorage.setItem('token', 'jwt_abc123');
    localStorage.setItem('user_id', '12345');
    localStorage.setItem('expires_at', Date.now() + 3600000);
  });
}"
```

## Penyimpanan sesi

### Daftar semua item sessionStorage

```bash
playwright-cli sessionstorage-list
```

### Ambil nilai tunggal

```bash
playwright-cli sessionstorage-get form_data
```

### Tetapkan nilai

```bash
playwright-cli sessionstorage-set step 3
```

### Hapus item tunggal

```bash
playwright-cli sessionstorage-delete step
```

### Bersihkan sessionStorage

```bash
playwright-cli sessionstorage-clear
```

## IndexedDB

### Daftar database

```bash
playwright-cli run-code "async page => {
  return await page.evaluate(async () => {
    const databases = await indexedDB.databases();
    return databases;
  });
}"
```

### Hapus database

```bash
playwright-cli run-code "async page => {
  await page.evaluate(() => {
    indexedDB.deleteDatabase('myDatabase');
  });
}"
```

## Pola umum

### Penggunaan kembali status autentikasi

```bash
# Step 1: Login and save state
playwright-cli open https://app.example.com/login
playwright-cli snapshot
playwright-cli fill e1 "user@example.com"
playwright-cli fill e2 "password123"
playwright-cli click e3

# Save the authenticated state
playwright-cli state-save auth.json

# Step 2: Later, restore state and skip login
playwright-cli state-load auth.json
playwright-cli open https://app.example.com/dashboard
# Already logged in!
```

### Simpan dan pulihkan roundtrip

```bash
# Set up authentication state
playwright-cli open https://example.com
playwright-cli eval "() => { document.cookie = 'session=abc123'; localStorage.setItem('user', 'john'); }"

# Save state to file
playwright-cli state-save my-session.json

# ... later, in a new session ...

# Restore state
playwright-cli state-load my-session.json
playwright-cli open https://example.com
# Cookies and localStorage are restored!
```

## Catatan keamanan

- Jangan pernah commit file status penyimpanan yang berisi token autentikasi
- Tambahkan `*.auth-state.json` ke `.gitignore`
- Hapus file status setelah otomatisasi selesai
- Gunakan variabel lingkungan untuk data sensitif
- Secara default, sesi berjalan dalam mode in-memory yang lebih aman untuk operasi sensitif
