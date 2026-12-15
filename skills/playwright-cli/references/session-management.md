# Manajemen sesi browser

Jalankan beberapa sesi browser terisolasi secara bersamaan dengan persistensi state.

## Sesi browser bernama

Gunakan flag `-s` untuk mengisolasi konteks browser:

```bash
# Browser 1: Authentication flow
playwright-cli -s=auth open https://app.example.com/login

# Browser 2: Public browsing (separate cookies, storage)
playwright-cli -s=public open https://example.com

# Commands are isolated by browser session
playwright-cli -s=auth fill e1 "user@example.com"
playwright-cli -s=public snapshot
```

## Properti isolasi sesi browser

Setiap sesi browser memiliki hal berikut secara independen:
- Cookies
- LocalStorage / SessionStorage
- IndexedDB
- Cache
- Riwayat penelusuran
- Tab yang terbuka

## Perintah sesi browser

```bash
# List all browser sessions
playwright-cli list

# Stop a browser session (close the browser)
playwright-cli close                # stop the default browser
playwright-cli -s=mysession close   # stop a named browser

# Stop all browser sessions
playwright-cli close-all

# Forcefully kill all daemon processes (for stale/zombie processes)
playwright-cli kill-all

# Delete browser session user data (profile directory)
playwright-cli delete-data                # delete default browser data
playwright-cli -s=mysession delete-data   # delete named browser data
```

## Variabel lingkungan

Tetapkan nama sesi browser default melalui variabel lingkungan:

```bash
export PLAYWRIGHT_CLI_SESSION="mysession"
playwright-cli open example.com  # Uses "mysession" automatically
```

## Pola umum

### Scraping secara bersamaan

```bash
#!/bin/bash
# Scrape multiple sites concurrently

# Start all browsers
playwright-cli -s=site1 open https://site1.com &
playwright-cli -s=site2 open https://site2.com &
playwright-cli -s=site3 open https://site3.com &
wait

# Take snapshots from each
playwright-cli -s=site1 snapshot
playwright-cli -s=site2 snapshot
playwright-cli -s=site3 snapshot

# Cleanup
playwright-cli close-all
```

### Sesi pengujian A/B

```bash
# Test different user experiences
playwright-cli -s=variant-a open "https://app.com?variant=a"
playwright-cli -s=variant-b open "https://app.com?variant=b"

# Compare
playwright-cli -s=variant-a screenshot
playwright-cli -s=variant-b screenshot
```

### Profil persisten

Secara default, profil browser hanya disimpan di memori. Gunakan flag `--persistent` pada `open` untuk menyimpan profil browser ke disk:

```bash
# Use persistent profile (auto-generated location)
playwright-cli open https://example.com --persistent

# Use persistent profile with custom directory
playwright-cli open https://example.com --profile=/path/to/profile
```

## Menghubungkan ke browser yang sedang berjalan

Gunakan `attach` untuk terhubung ke browser yang sudah berjalan, bukan meluncurkan browser baru.

### Menghubungkan berdasarkan nama channel

Hubungkan ke instance Chrome atau Edge yang sedang berjalan berdasarkan nama channel-nya. Browser tersebut harus mengaktifkan remote debugging: buka `chrome://inspect/#remote-debugging` di browser tujuan dan centang "Allow remote debugging for this browser instance".

```bash
# Attach to Chrome
playwright-cli attach --cdp=chrome

# Attach to Chrome Canary
playwright-cli attach --cdp=chrome-canary

# Attach to Microsoft Edge
playwright-cli attach --cdp=msedge

# Attach to Edge Dev
playwright-cli attach --cdp=msedge-dev
```

Channel yang didukung: `chrome`, `chrome-beta`, `chrome-dev`, `chrome-canary`, `msedge`, `msedge-beta`, `msedge-dev`, `msedge-canary`.

Jika `--session` tidak diberikan, sesi akan dinamai berdasarkan channel tersebut (misalnya `--cdp=msedge` membuat sesi bernama `msedge`), sehingga attach paralel ke Chrome dan Edge tidak bertabrakan pada `default`. Berikan `--session=<name>` untuk menggantinya.

### Menghubungkan melalui endpoint CDP

Hubungkan ke browser yang mengekspos endpoint Chrome DevTools Protocol:

```bash
playwright-cli attach --cdp=http://localhost:9222
```

### Menghubungkan melalui ekstensi browser

Hubungkan ke browser dengan ekstensi Playwright terpasang:

```bash
playwright-cli attach --extension
```

### Melepaskan

Putuskan sesi yang terhubung tanpa memengaruhi browser eksternal:

```bash
# Detach the default attached session
playwright-cli detach

# Detach a specific attached session
playwright-cli -s=msedge detach
```

`detach` hanya berfungsi pada sesi yang dibuat melalui `attach`. Untuk sesi yang dibuat melalui `open`, gunakan `close`.

## Sesi browser default

Jika `-s` tidak disertakan, perintah akan menggunakan sesi browser default:

```bash
# These use the same default browser session
playwright-cli open https://example.com
playwright-cli snapshot
playwright-cli close  # Stops default browser
```

## Konfigurasi sesi browser

Konfigurasikan sesi browser dengan pengaturan tertentu saat membuka:

```bash
# Open with config file
playwright-cli open https://example.com --config=.playwright/my-cli.json

# Open with specific browser
playwright-cli open https://example.com --browser=firefox

# Open in headed mode
playwright-cli open https://example.com --headed

# Open with persistent profile
playwright-cli open https://example.com --persistent
```

## Praktik terbaik

### 1. Beri nama sesi browser secara semantik

```bash
# GOOD: Clear purpose
playwright-cli -s=github-auth open https://github.com
playwright-cli -s=docs-scrape open https://docs.example.com

# AVOID: Generic names
playwright-cli -s=s1 open https://github.com
```

### 2. Selalu bersihkan

```bash
# Stop browsers when done
playwright-cli -s=auth close
playwright-cli -s=scrape close

# Or stop all at once
playwright-cli close-all

# If browsers become unresponsive or zombie processes remain
playwright-cli kill-all
```

### 3. Hapus data browser lama

```bash
# Remove old browser data to free disk space
playwright-cli -s=oldsession delete-data
```
