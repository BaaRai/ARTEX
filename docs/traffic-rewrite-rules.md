# Aturan rewrite capture proxy

Aturan rewrite mencocokkan request atau response yang melewati capture proxy dan menjelaskan
cara mengubahnya: method, path dan query, header, body, status code.

**Status: capture proxy menerapkan aturan yang aktif ke traffic HTTP (fase request dan response),
mencatat tindakannya, menandai snapshot bukti yang terikat, mendukung opt-in aturan per replay, membawa
provenance rewrite di traffic archive v2, menampilkan counter rewrite dan filter/flag rewritten pada
`GET /api/traffic`, dan menampilkan filter dan badge di halaman Traffic.** Belum termasuk dalam perubahan ini:
UI web untuk pengelolaan aturan. Lihat [Penerapan di capture proxy](#application-in-the-capture-proxy)
untuk hal yang tercakup dan yang tidak tercakup.

Aturan adalah kemudahan bagi operator, bukan kontrol keamanan: aturan yang gagal membiarkan pesan
tidak berubah (fail open).

## Aturan

| Field | Arti |
|---|---|
| `name` | Wajib. |
| `enabled` | Aturan dibuat dalam keadaan nonaktif, apa pun isi request. Aktifkan melalui toggle atau pembaruan. |
| `phase` | `request` atau `response`. |
| `priority` | Aturan dijalankan berdasarkan priority naik, lalu id naik: priority tertinggi dijalankan terakhir dan menang. Setiap aturan melihat output aturan sebelumnya. |
| `matchers` | Objek, lihat di bawah. |
| `actions` | Array, minimal satu, lihat di bawah. |
| `note` | Teks bebas. |

### Matcher

Semua matcher pada sebuah aturan harus terpenuhi. Matcher yang tidak ditentukan dianggap true.

| Matcher | Fase | Arti |
|---|---|---|
| `methods` | keduanya | Daftar method, case-insensitive. |
| `host` | keduanya | Nama host tanpa port, case-insensitive: nama persis, atau glob sufiks `*.example.com` (tidak mencocokkan `example.com`). Tidak ada wildcard lain. |
| `url_regex` | keduanya | Diterapkan pada path dan query. |
| `headers` | keduanya | Daftar `{name, value_regex}` pada header request. Nama bersifat case-insensitive; `value_regex` kosong menguji keberadaan. |
| `body_regex` | keduanya | Diterapkan pada body request. |
| `status` | response | Daftar kode (`404`) atau kelas (`4xx`), salah satu di antaranya. |
| `resp_headers` | response | Seperti `headers`, pada response. |
| `resp_body_regex` | response | Diterapkan pada body response. |

Dalam fase response, matcher request melihat request sebagaimana dikirim ke target, yaitu
setelah aturan fase request.

Regular expression menggunakan sintaks `regexp` milik Go (RE2).

### Actions

| Aksi | Fase | Field | Efek |
|---|---|---|---|
| `set_method` | request | `value` | Mengganti method. `CONNECT` ditolak. |
| `set_path_query` | request | `value` | Mengganti path dan query. Harus diawali `/`. |
| `replace_url` | request | `regex`, `value` | Penggantian regex pada path dan query saja. |
| `delete_header` | keduanya | `name` | Menghapus setiap nilai header. |
| `set_header` | keduanya | `name`, `value` | Mengganti setiap nilai header dengan satu nilai. |
| `replace_header` | keduanya | `name`, `regex`, `value` | Penggantian regex pada setiap nilai. |
| `set_body` | keduanya | `value` | Mengganti body. |
| `replace_body` | keduanya | `regex`, `value` | Penggantian regex pada body. |
| `set_status` | response | `value` | Mengganti status code: 200 hingga 599, kecuali 204 dan 304. |

Dalam penggantian, `value` adalah template: `$1` atau `${name}` menyisipkan capture group.

Dalam sebuah aturan, aksi dijalankan dalam urutan tetap apa pun urutan daftarnya: method dan URL,
`delete_header`, `set_header` dan `replace_header` (dalam urutan pencantuman), body, status. Aturan bersifat
atomik: jika satu aksi gagal, tidak ada aksi aturan yang diterapkan.

Aturan tidak pernah dapat mengubah scheme, host, atau port. Target header berikut ditolak: `Host`,
`Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `TE`, `Trailer`, `Expect`,
`Upgrade` dan setiap header `Proxy-*`. Nilai header tidak boleh mengandung line break atau byte NUL.

Aturan yang membaca atau menulis ulang body dilewati seluruhnya, termasuk aksi header, URL, dan status,
ketika body tersebut biner, lebih besar dari 1 MiB, terkompresi (`Content-Encoding` selain `identity`),
streamed, atau tidak ada menurut protokol (response terhadap `HEAD`, status 1xx, 204, atau 304).

### Aksi sensitif

Aksi yang ditandai `"sensitive": true` tidak menyertakan `value`-nya dalam respons API apa pun. Pembacaan
mengembalikan aksi tanpa `value` dan dengan `"value_set": true`.

Pada pembaruan, aksi sensitif yang dikirim tanpa `value` tetap menyimpan nilai yang tersimpan, selama
aturan yang tersimpan memiliki tepat satu aksi sensitif dengan tipe, nama header (case-insensitive), dan
`regex` yang sama, terlepas dari posisinya: aksi dapat disusun ulang tanpa mengirim nilainya. Ketika
aturan yang tersimpan tidak memiliki aksi tersebut, atau memiliki beberapa (tipe sama, nama sama, `regex`
sama), pembaruan ditolak dengan HTTP 400 dan nilai harus dikirim kembali. `"value": ""` eksplisit adalah
sebuah nilai.

Nilai sensitif yang tersimpan tidak ditulis ke tujuan baru. Ketika pembaruan mempertahankan setidaknya satu
nilai tersimpan, matcher `host` harus tetap sama (dibandingkan secara case-insensitive); jika tidak,
pembaruan ditolak dengan HTTP 400 dan nilai harus dikirim kembali atau dibersihkan. Matcher `url_regex`
bukan bagian perbandingan ini, keterbatasan yang diterima: nilai yang dipertahankan mengikuti aturan yang
mengubah `url_regex` pada host yang sama.

Flag ini hanya mencakup nilai aksi. Matcher tidak disamarkan. Nilai yang ditempatkan aksi di
URL, ditandai sensitif atau tidak, dikirim ke target sebagai bagian URL.

## Batasan

| Batasan | Nilai |
|---|---|
| Aturan | 100, 50 di antaranya aktif |
| Regular expression | 1 KiB |
| Nilai atau template penggantian | 1 MiB |

Request yang melebihi batasan ditolak dengan HTTP 400.

## API

Semua rute memerlukan token administrator, seperti `/api` lainnya.

| Rute | Efek |
|---|---|
| `GET /api/traffic/rewrite-rules` | `{"rules": [...]}` dalam urutan eksekusi. |
| `POST /api/traffic/rewrite-rules` | Membuat aturan (nonaktif). |
| `PUT /api/traffic/rewrite-rules/{id}` | Mengganti aturan. |
| `DELETE /api/traffic/rewrite-rules/{id}` | Menghapus aturan. |
| `POST /api/traffic/rewrite-rules/{id}/toggle` | Body `{"enabled": true}`. |

Aturan yang ditolak validasi, atau batasan yang sudah tercapai, mendapat balasan 400; id yang tidak dikenal
mendapat balasan 404.

```json
{
  "name": "staging token",
  "phase": "request",
  "priority": 10,
  "matchers": {"host": "*.staging.example.com", "methods": ["GET", "POST"]},
  "actions": [
    {"type": "set_header", "name": "Authorization", "value": "Bearer ...", "sensitive": true},
    {"type": "replace_url", "regex": "^/v1/", "value": "/v2/"}
  ],
  "note": ""
}
```

Aturan dalam response juga membawa `load_error` ketika aktif tetapi tidak dimuat dalam snapshot yang berjalan
(misalnya aturan yang disimpan versi lama yang ditolak validasi saat ini), dan `last_error`
(`class`, `at`, `count`) untuk error runtime paling baru. `last_error` disimpan di memori dan hilang
saat restart.

Aturan tidak pernah diekspos sebagai tool agen.

## Penyimpanan

Aturan disimpan di tabel PostgreSQL `traffic_rewrite_rules` (migration
`0005_traffic_rewrite_rules.sql`). Aturan merupakan konfigurasi global dan bukan bagian arsip tugas.
Kolom `matchers` dan `actions` dienkripsi saat disimpan dengan kunci rahasia instance,
seperti secret yang tersimpan lainnya: backup database tanpa `keys/secret.key` (atau `ARTEX_SECRET_KEY`)
tidak dapat memulihkannya, dan ARTEX menolak dimulai dengan kunci yang tidak dapat membukanya.

Server menyusun aturan aktif menjadi snapshot immutable saat startup dan setelah setiap perubahan aturan,
lalu menyerahkannya ke proxy tanpa restart.

## Penerapan di capture proxy

Proxy menerapkan snapshot ke setiap exchange dalam dua fase. Fase request berjalan sebelum
request dikirim ke target; fase response berjalan sebelum response dikembalikan ke client. Setiap
aturan melihat output aturan sebelumnya. Hanya aturan yang fasenya cocok dengan langkah yang
dijalankan, dan aturan yang gagal membiarkan pesan apa adanya (fail open).

### Apa yang dicatat

Untuk exchange yang ditulis ulang, catatan menyimpan request sebagaimana dikirim client dan response
sebagaimana dikirim target. Nilai hasil rewrite tidak disimpan sebagai data asli exchange.

- Setiap aksi yang dijalankan (applied, skipped, atau failed) ditulis di tabel SQLite
  `exchange_rewrites`, dalam transaksi yang sama dengan exchange itu sendiri, dengan id aturan, salinan
  aturan sebagaimana diterapkan, aksi, hasil, dan alasan.
- Nilai sebelum disimpan sebagai SHA-256-nya. Nilai sesudah disimpan sebagai nilai itu sendiri,
  inline atau di blob store ketika ukurannya besar, beserta SHA-256-nya. Aksi sensitif tidak menyimpan
  nilai maupun hash polos: nilai sesudahnya tidak disimpan, dan hash yang dihasilkan berupa HMAC berkunci
  bila kunci tersedia (kosong bila tidak ada). HMAC yang sama berlaku untuk aksi berikutnya pada field
  yang ditulis aksi sensitif.
- `traffic_get` menampilkan baris `=== REWRITTEN ===` yang menyebut id aturan ketika exchange diubah.
  Baris tersebut menyatakan bahwa nilai yang ditampilkan adalah nilai asli.
- `traffic_search` hanya mencari nilai asli dan tidak pernah menemukan nilai yang ditulis aturan.

Alasan aturan tidak diterapkan dicatat dalam trace, misalnya `not rewritten: binary`,
`not rewritten: stream`, atau `not rewritten: snapshot capacity`.

### Stream: SSE dan WebSocket

- **SSE** (`text/event-stream`): status dan header ditulis ulang pada awal stream
  (SSEStart), karena dikirim sekali. Frame event berikutnya dilewati tanpa perubahan.
- **WebSocket**: tidak ditulis ulang. Library capture memanggil hook mulai setelah upgrade selesai dan
  melakukan short-circuit pada upgrade sebelum hook request dan response berjalan, sehingga status dan
  header handshake tidak dapat diubah. Frame dilewati tanpa perubahan. Exchange
  dicatat dalam trace sebagai `not rewritten: stream`.

### Respons besar

go-mitmproxy tidak memanggil response hook untuk body berukuran 5 MiB atau lebih (default
`StreamLargeBodies` miliknya). Response tersebut diteruskan ke client tanpa perubahan dan tidak dicatat
secara penuh, dan tidak ada aturan response yang berjalan padanya.

### Batasan snapshot

Setiap exchange dengan trace rewrite (setidaknya satu aturan cocok dan menghasilkan baris: applied,
skipped, atau failed) menyimpan salinan asli di memori sampai selesai. Batasan:

| Batasan | Nilai |
|---|---|
| Entri yang menyimpan request asli | 1024 |
| Byte yang ditahan oleh entri tersebut | 64 MiB |
| Tombstone (slot yang datanya sudah dilepas) | 4096 |
| Waktu setelah slot flow aktif boleh diubah menjadi tombstone (lihat di bawah) | 15 menit |

Ketika tidak ada ruang, request tidak ditulis ulang. Exchange dicatat dalam trace
`not rewritten: snapshot capacity` ketika slot tombstone bebas; ketika tabel tombstone penuh, request
ditolak tanpa baris trace sama sekali (penolakan dihitung dan dicatat log, paling banyak sekali per menit).
Slot flow yang selesai dibersihkan saat koneksinya ditutup (paling banyak sekali per detik) dan setidaknya
sekali per menit selama slot masih ada. TTL 15 menit tidak pernah menghapus slot flow aktif: setelah batas
itu terlewati, slot dapat diubah menjadi tombstone bila reservasi baru memerlukan ruang.

### Replay

`POST /api/traffic/replay` mengirim request yang telah diedit melalui recording proxy agar exchange
tercatat di Traffic, tetapi **secara default melewati capture rewrite rules** (`apply_rules: false`). Untuk
menjalankan aturan capture yang aktif terhadap replay dan mencatatnya dalam trace seperti traffic hasil
capture, ikut sertakan dengan `"apply_rules": true` (atau centang **Apply capture rewrite rules** di panel Replay).

Ketika `apply_rules` false, `traffic.Replay` mendaftarkan nonce heksadesimal acak 32 byte sekali pakai
dalam registry yang disimpan di memori, melampirkan header internal `X-ARTEX-Replay-Nonce: <nonce>`, dan
menghapus nonce saat pemanggilan selesai. Capture proxy menghapus `X-ARTEX-Replay-Nonce` tanpa syarat di
hook request agar target tidak pernah melihatnya; hanya nilai yang cocok dengan nonce terdaftar yang
melewati fase aturan request dan response, sedangkan header palsu apa pun dihapus dan diabaikan.

### Statistik

`GET /api/traffic` menyertakan objek `rewrite` yang mengekspos counter `RewriteStats` milik proxy sejak
mulai berjalan: `large_responses`, `capacity_refusals`, `tombstone_drops`, `conversions`, dan `sweeps`.

### Daftar traffic

Setiap exchange yang dikembalikan `GET /api/traffic` membawa `"rewritten": true|false`, dihitung dengan
pemeriksaan `EXISTS` terhadap `exchange_rewrites` untuk baris dengan `outcome = 'applied'` (aturan
skipped atau failed tidak menandai exchange sebagai rewritten).

`GET /api/traffic` menerima parameter query opsional `rewritten`:

- `all` (default bila dihilangkan atau tidak dikenali): mengembalikan semua exchange.
- `rewritten` (alias `true`): mengembalikan hanya exchange dengan setidaknya satu baris rewrite applied.
- `original` (alias `false`): mengembalikan hanya exchange tanpa baris rewrite applied.

Filter ini digabungkan dengan `host`, `method`, `path`, `status`, `q`, `body`, `resp_min`, dan
`resp_max` menggunakan `AND`, dan `total` serta pagination mencerminkan himpunan hasil filter. Halaman
Traffic menampilkan filter di samping filter yang sudah ada dan merender badge `Rewritten` pada baris rewritten.

### Arsip tugas (v2)

Arsip tugas mengekspor traffic hasil capture ke `traffic/traffic.json` menggunakan **versi format 2**:

- Setiap `ArchiveExchange` membawa field opsional `rewritten` (`bool`) dan `rewrite_rule_ids` (`[]int64`),
  sesuai dengan `RewriteInfo` (hanya baris applied, terurut menaik, dan unik). Exchange tanpa rewrite
  applied tidak menyertakan kedua field.
- Output tetap deterministik: exchange diurutkan berdasarkan `(ts, id)`, `rewrite_rule_ids` terurut
  dan unik, dan `blobs` terurut sehingga ekspor ulang data yang sama menghasilkan `traffic.json` yang
  identik byte per byte.
- `ImportArchive` menerima versi 1 dan 2 dan menolak versi lain apa pun. Entri versi 1 diimpor tanpa
  rewrite dan tanpa ID aturan. Entri versi 2 yang ditandai `rewritten: true` merekonstruksi baris
  applied minimal di `exchange_rewrites` (`phase = 'archived'`, `outcome = 'applied'`,
  `reason = 'archived'`, `rule_snapshot = NULL`) untuk setiap ID aturan unik (atau satu baris `NULL`
  untuk `rule_id` ketika `rewrite_rule_ids` kosong), dengan mempertahankan `RewriteInfo`, header dari
  `traffic_get` berupa `=== REWRITTEN ===`, provenance pengikatan bukti, dan filter daftar traffic tanpa
  membuat snapshot aturan atau fase request/response palsu. Baris hot yang sudah ada selalu menang saat impor.
