# Tracing

Rekam trace eksekusi secara detail untuk keperluan debugging dan analisis. Trace mencakup snapshot DOM, screenshot, aktivitas jaringan, dan log console.

## Penggunaan dasar

```bash
# Start trace recording
playwright-cli tracing-start

# Perform actions
playwright-cli open https://example.com
playwright-cli click e1
playwright-cli fill e2 "test"

# Stop trace recording
playwright-cli tracing-stop
```

## File output trace

Saat tracing dimulai, Playwright membuat direktori `traces/` dengan beberapa file:

### `trace-{timestamp}.trace`

**Log tindakan**: file trace utama yang berisi:

- Setiap tindakan yang dilakukan (klik, pengisian, navigasi)
- Snapshot DOM sebelum dan sesudah setiap tindakan
- Screenshot pada setiap langkah
- Informasi timing
- Pesan console
- Lokasi sumber

### `trace-{timestamp}.network`

**Log jaringan**: aktivitas jaringan lengkap:

- Semua request dan response HTTP
- Header dan body request
- Header dan body response
- Timing (DNS, connect, TLS, TTFB, download)
- Ukuran resource
- Request yang gagal dan error

### `resources/`

**Direktori resources**: resource yang disimpan dalam cache:

- Gambar, font, stylesheet, script
- Body response untuk replay
- Aset yang diperlukan untuk merekonstruksi kondisi halaman

## Yang direkam dalam trace

| Kategori | Detail |
|----------|---------|
| **Tindakan** | Klik, pengisian, hover, input keyboard, navigasi |
| **DOM** | Snapshot DOM penuh sebelum dan sesudah setiap tindakan |
| **Screenshot** | Kondisi visual pada setiap langkah |
| **Jaringan** | Semua request, response, header, body, dan timing |
| **Console** | Semua pesan console.log, warn, dan error |
| **Timing** | Waktu yang tepat untuk setiap operasi |

## Kasus penggunaan

### Debugging tindakan yang gagal

```bash
playwright-cli tracing-start
playwright-cli open https://app.example.com

# This click fails - why?
playwright-cli click e5

playwright-cli tracing-stop
# Open trace to see DOM state when click was attempted
```

### Menganalisis performa

```bash
playwright-cli tracing-start
playwright-cli open https://slow-site.com
playwright-cli tracing-stop

# View network waterfall to identify slow resources
```

### Merekam bukti

```bash
# Record a complete user flow for documentation
playwright-cli tracing-start

playwright-cli open https://app.example.com/checkout
playwright-cli fill e1 "4111111111111111"
playwright-cli fill e2 "12/25"
playwright-cli fill e3 "123"
playwright-cli click e4

playwright-cli tracing-stop
# Trace shows exact sequence of events
```

## Trace vs video vs screenshot

| Fitur | Trace | Video | Screenshot |
|---------|-------|-------|------------|
| **Format** | File .trace | Video .webm | Gambar .png/.jpeg |
| **Inspeksi DOM** | Ya | Tidak | Tidak |
| **Detail jaringan** | Ya | Tidak | Tidak |
| **Replay langkah demi langkah** | Ya | Berkelanjutan | Satu frame |
| **Ukuran file** | Sedang | Besar | Kecil |
| **Paling cocok untuk** | Debugging | Demo | Tangkapan cepat |

## Praktik terbaik

### 1. Mulai tracing sebelum masalah terjadi

```bash
# Trace the entire flow, not just the failing step
playwright-cli tracing-start
playwright-cli open https://example.com
# ... all steps leading to the issue ...
playwright-cli tracing-stop
```

### 2. Bersihkan trace lama

Trace dapat menghabiskan banyak ruang disk:

```bash
# Remove traces older than 7 days
find .playwright-cli/traces -mtime +7 -delete
```

## Keterbatasan

- Trace menambah overhead pada otomasi
- Trace berukuran besar dapat menghabiskan banyak ruang disk
- Sebagian konten dinamis mungkin tidak dapat direplay dengan sempurna
