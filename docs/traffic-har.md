# Impor dan ekspor traffic HAR 1.2

ARTEX mendukung impor dan ekspor traffic HTTP yang ditangkap menggunakan format JSON **HAR 1.2** agar operator dapat memasukkan hasil tangkapan dari DevTools browser atau proxy eksternal ke Traffic store dan mengekspor subset terfilter keluar dari ARTEX.

Kedua route memerlukan JWT administrator standar (`Authorization: Bearer <token>`) seperti route lain di `/api/traffic`, dan mengembalikan `503` ketika traffic store tidak tersedia.

---

## Impor: `POST /api/traffic/import/har`

### Format permintaan

Kirim dokumen JSON HAR 1.2 mentah langsung sebagai body permintaan HTTP (`Content-Type: application/json`), dengan batas standar body JSON API (**32 MiB**; body yang lebih besar mengembalikan `413 Request Entity Too Large`).

```bash
curl -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  --data-binary @capture.har \
  http://127.0.0.1:8787/api/traffic/import/har
```

Halaman Traffic juga menyediakan pemilih file **Import HAR** (dengan batas 32 MiB yang sama) yang membaca file `.har` / `.json`, mengirimkannya ke endpoint ini, menampilkan status loading/error dan ringkasan jumlah, lalu me-refresh tabel.

### Validasi dan penanganan error

Permintaan ditolak dengan `400 Bad Request` yang menyebutkan alasannya ketika:

- body kosong atau JSON tidak valid (termasuk konten setelah objek root),
- objek `log` tidak ada,
- `log.version` bukan `"1.2"`,
- `log.entries` tidak ada atau `null`,
- `log.entries` melebihi batas entry per impor (`2000` entries).

Entry individual yang tidak valid (invalid `startedDateTime`, URL non-HTTP(S), metode HTTP tidak valid, nama atau nilai header/cookie yang mengandung CR/LF/NUL, status di luar rentang, base64 tidak valid atau encoding body yang tidak didukung) **tidak** menggagalkan seluruh impor: entry tersebut dihitung di `failed` dan dilaporkan di `errors` (hingga 50 detail error) sementara entry yang valid tetap diimpor. Pseudo-header HTTP/2 yang diawali `:` (seperti `:authority` atau `:method` dari DevTools browser) dilewati dengan bersih.

### Respons

```json
{
  "imported": 12,
  "skipped": 3,
  "failed": 1,
  "truncated": false,
  "errors": [
    { "index": 4, "url": "notaurl", "reason": "invalid request url \"notaurl\"" }
  ]
}
```

### ID deterministik, kesetiaan round-trip, dan idempotensi

- **Ekspor ARTEX (`_artexExchangeId`)**: Setiap entry yang diekspor ARTEX membawa field kustom HAR 1.2 `_artexExchangeId` berisi ID exchange yang tersimpan. Ketika `_artexExchangeId` yang valid (`[A-Za-z0-9._:-]`, 1 sampai 128 karakter) ada saat impor, ARTEX mempertahankannya. Hal ini menjamin bahwa dua exchange ARTEX berbeda yang tercatat dalam detik yang sama dengan metode, URL, status, dan body yang identik **tidak** menyatu menjadi satu baris ketika diimpor ke store baru, dan bahwa impor ulang hasil ekspor ke store sumber tetap idempotent (`skipped`).
- **HAR eksternal (tanpa `_artexExchangeId`)**: Setiap entry menerima ID berbasis konten yang deterministik:

```text
har-<hex(sha256(ts_unix_seconds + NUL + METHOD + NUL + canonical_url + NUL + status + NUL + sha256(req_body) + NUL + sha256(resp_body)))>
```

  `ts_unix_seconds` adalah `startedDateTime` yang diurai sebagai RFC 3339 dan dipotong ke detik Unix UTC (sesuai `exchanges.ts`). Impor ulang HAR eksternal yang sama melewati ID yang sudah ada (`INSERT OR IGNORE`, baris hot selalu menang). Entry identik dalam HAR eksternal yang sama yang berbagi `(ts_unix_seconds, method, canonical_url, status, req_body, resp_body)` dideduplikasi (yang pertama diimpor, duplikat dihitung di `skipped`).

### Penyimpanan, body, cookie, `postData.params`, dan userinfo

- **Userinfo URL**: Setiap userinfo `user:pass@` di `request.url` dihapus sebelum menyimpan, mengindeks, menampilkan daftar, mengekspor, atau melaporkan error (sesuai asset store ARTEX).
- `host` diturunkan dari `URL.Hostname()` dan `url_template` dari `db.TemplatePath(URL.EscapedPath())`; `path` tetap kosong.
- **Body dan base64**: `response.content.text` dan `request.postData.text` disimpan sebagai byte UTF-8 mentah ketika `encoding` kosong, dan didekode melalui base64 standar ketika `encoding` adalah `"base64"`. Ketika `request.postData.text` kosong dan `request.postData.params` terisi, ARTEX merekonstruksi body formulir sebagai `application/x-www-form-urlencoded` (dengan urutan parameter dipertahankan).
- **Array cookie**: Ketika `request.headers` belum menyertakan header `Cookie` dan `request.cookies` tidak kosong, ARTEX membuat header `Cookie` dari `request.cookies`. Demikian pula, ketika `response.headers` belum menyertakan header `Set-Cookie` dan `response.cookies` tidak kosong, ARTEX membuat header `Set-Cookie` dari `response.cookies`. Ketika header sudah ada, header tersebut dipertahankan apa adanya tanpa duplikasi.
- `req_len` dan `resp_len` mencatat panjang byte aktual hasil dekode.
- `content_type` berasal dari `response.content.mimeType` (dengan cadangan header `Content-Type` respons).
- Body yang lebih besar dari ambang inline 256 KiB dialihkan ke blob store yang dialamatkan konten (`_blobs/sha256/...`) dengan baris `blob_refs`, dan body teks yang dapat dicari ditambahkan ke indeks full-text `ex_fts`, sama seperti tangkapan proxy dan `ImportArchive`.

### Aturan penulisan ulang tangkapan tidak diterapkan

Impor HAR menulis langsung ke traffic store tanpa melewati proxy tangkapan MITM. **Aturan penulisan ulang tangkapan tidak pernah diterapkan pada exchange yang diimpor**, tidak ada baris `exchange_rewrites` yang dibuat, dan baris yang diimpor selalu memiliki `rewritten: false`.

### Batas impor

| Batas | Default | Perilaku ketika terlampaui |
|---|---|---|
| Body permintaan HTTP mentah | 32 MiB | `413 Request Entity Too Large` |
| Entry per HAR | 2,000 | `400 Bad Request` |
| Total byte body permintaan + respons hasil dekode | 32 MiB | Berhenti mengimpor entry sisanya, menetapkan `"truncated": true`, menghitung entry sisanya di `skipped`, dan menambahkan item penjelasan di `errors`. |

---

## Ekspor: `GET /api/traffic/export/har`

### Permintaan dan filter

Mengembalikan dokumen HAR 1.2 `application/json` (`Content-Disposition: attachment; filename="artex-traffic.har"`) yang diurutkan secara deterministik berdasarkan `(ts ASC, id ASC)`.

Endpoint ini menggunakan kembali parser filter dan pembangun predikat SQL yang sama dengan `GET /api/traffic`, dan mendukung:

- `host`, `method`, `path`, `status`, `q`, `body`, `rewritten` (`all` | `rewritten` | `original` | `true` | `false`), `resp_min`, `resp_max`, `since`, `until`.

`since` dan `until` adalah batas waktu tangkapan opsional dan inklusif dalam format RFC 3339 dengan zona waktu, misalnya `2026-06-01T08:00:00Z`. Offset numerik harus di-URL-encode (misalnya, `+02:00` sebagai `%2B02:00`). Batas menggunakan presisi detik Unix pada store; detik fraksional dipotong. Setiap batas dapat digunakan sendiri. Nilai kosong diabaikan, timestamp tidak valid mengembalikan `400 Bad Request`, dan rentang terbalik tidak cocok dengan exchange mana pun. Batas ini dikombinasikan dengan filter lain dan berlaku untuk daftar, total yang cocok, dan ekspor HAR.

Input **Captured from** dan **Captured until** di halaman Traffic menggunakan zona waktu lokal browser dan mengonversi ke UTC untuk permintaan API. **Export HAR** menggunakan batas waktu yang diterapkan yang sama; **Clear filters** menghapus batas tersebut.

### Kepatuhan HAR 1.2 dan placeholder tidak dikenal

- `log.version` adalah `"1.2"` dan `log.creator` adalah `{"name": "ARTEX", "version": "<build-version>"}`.
- `startedDateTime` diformat dari `exchanges.ts` sebagai RFC 3339 UTC, dan `_artexExchangeId` membawa ID exchange yang tersimpan.
- Header permintaan dan respons diurai dari head mentah yang tersimpan (`req_head` / `resp_head`). ARTEX tidak mengarang `serverIPAddress` atau header yang tidak ada di store.
- Field HAR 1.2 wajib yang nilainya tidak dicatat ARTEX dikeluarkan dengan **placeholder tidak dikenal** eksplisit daripada pengukuran yang dibuat-buat:
  - `entry.time`: `0`
  - `entry.cache`: `{}`
  - `entry.timings`: `{"send": -1, "wait": -1, "receive": -1}` (tidak dikenal/tidak tersedia per HAR 1.2)
  - `request.cookies`, `request.queryString`, `response.cookies`: `[]`
  - `request.headersSize`, `response.headersSize`: `-1` (tidak dikenal per HAR 1.2)
  - `response.redirectURL`: `""`
- Body dibaca penuh dari kolom inline atau blob yang dialihkan: body UTF-8 valid tanpa NUL dikeluarkan sebagai `text` biasa, dan body biner / non-UTF-8 dikeluarkan dengan `encoding: "base64"`.

### Batas ekspor, invarian kompatibilitas impor, dan pelaporan pemotongan

| Batas | Default | `truncatedReason` |
|---|---|---|
| Entry yang diekspor | 1,000 | `max_entries` |
| Total header dan body permintaan + respons mentah | 20 MiB | `max_bytes` |
| Batas pengaman ukuran JSON hasil marshal | 31 MiB | `max_bytes` |

**Invarian batas**: Setiap HAR yang dihasilkan oleh `GET /api/traffic/export/har` muat dalam batas body HTTP **32 MiB** milik `POST /api/traffic/import/har` (dan batas file 32 MiB di halaman Traffic). Header dan body mentah dibatasi di **20 MiB** agar ekspansi base64 skenario terburuk (`4/3x ≈ 26.7 MiB`) ditambah struktur JSON tetap jauh di bawah 32 MiB, didukung batas **31 MiB** untuk JSON hasil marshal eksplisit sehingga payload yang sangat ter-escape JSON pun tidak dapat memicu `413` saat impor ulang.

Pemotongan selalu dilaporkan. Setiap ekspor melaporkan pemotongan tersebut di header respons HTTP dan di field `log` kustom HAR 1.2 yang diawali `_`:

- Header:
  - `X-ARTEX-HAR-Truncated: true|false`
  - `X-ARTEX-HAR-Truncated-Reason: max_entries|max_bytes` (ketika dipotong)
  - `X-ARTEX-HAR-Exported: <count>`
  - `X-ARTEX-HAR-Matched: <total matching rows>`
- JSON (objek `log`, dihilangkan ketika tidak dipotong):
  - `_truncated: true`
  - `_truncatedReason: "max_entries" | "max_bytes"`
  - `_totalMatched: <total matching rows>`
