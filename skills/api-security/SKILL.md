---
name: api-security
description: "Jalankan skill ini ketika tugasnya adalah pengujian ofensif yang sah terhadap API REST, GraphQL, WebSocket, atau SOAP di luar recon, yaitu kelemahan autentikasi dan otorisasi (BOLA, IDOR, BFLA), kelemahan JWT dan OAuth, penyalahgunaan khusus GraphQL, validasi input, logika bisnis, kebingungan kepercayaan rate limit, dan paparan data berlebih."
---

# Pengujian keamanan API (REST, GraphQL, WebSocket, SOAP)

Skill ini adalah pasangan hunting untuk api-recon. api-recon memetakan permukaan API lalu berhenti, skill ini menyerang permukaan yang sudah dipetakan dalam engagement yang sah. Gate kualitas temuan yang berlaku dan gate adversarial dalam system prompt Anda berlaku di seluruh proses, dan temuan access control baru dianggap ada setelah akun atau role kedua membuktikan bahwa batasnya nyata.

Atribusi: diadaptasi dari playbook `api-security` milik [zhaoxuya520/reverse-skill](https://github.com/zhaoxuya520/reverse-skill) (MIT License).

## Batasan

- Uji rate-limit dan load test hanya dalam budget dampak tertulis dari engagement. Sebagian besar program bounty melarang denial of service secara langsung; volume yang menurunkan layanan bagi pengguna lain berada di luar batas. Uji race condition menggunakan beberapa request konkuren, jangan pernah load tools.
- Jangan eksfiltrasi data pengguna asli untuk membuktikan BOLA. Satu record yang Anda berhak akses, atau akun kedua milik Anda sendiri, sudah cukup sebagai bukti.
- Payload destruktif (penghapusan, mass assignment pada write endpoint) hanya terhadap akun dan resource yang dibuat untuk pengujian.
- Setiap temuan yang terkonfirmasi membutuhkan artefak yang dapat di-replay: request persis, response persis, dan konteks otorisasi yang menghasilkannya.

## Checklist per fase

### Fase 1: penemuan (serah terima dari api-recon)

- Sumber spec: `/swagger.json`, `/openapi.json`, `/api-docs`, `/graphql`, bundle JS, robots.txt.
- Brute force path yang tidak terdokumentasi: ffuf dengan wordlist bawaan (`/opt/wordlists/api.txt` di dalam image, `./wordlists/api.txt` secara lokal; `common.txt` untuk penemuan konten umum) atau kiterunner untuk run yang lebih besar.
- Introspeksi GraphQL, tiga tingkatan: query introspeksi lengkap; query yang dipangkas bila versi lengkap diblokir; `__schema { types { name } }` minimal sebagai probe terakhir.

### Fase 2: autentikasi

JWT (jwt_tool atau manual):

- [ ] `alg: none`: header ditulis ulang, signature dilepas.
- [ ] key confusion: public key RS256 diterima sebagai secret HS256.
- [ ] secret HMAC lemah: dictionary attack (`jwt_tool -C -d wordlist.txt`).
- [ ] claims kedaluwarsa atau diubah: `exp`, `iat`, `sub`, `role`.
- [ ] injeksi `kid`: path traversal di dalam key id.

OAuth 2.0:

- [ ] manipulasi `redirect_uri` yang mengarah ke pencurian authorization code.
- [ ] `state` hilang (CSRF pada flow otorisasi).
- [ ] kebocoran token lewat `Referer` atau log platform.
- [ ] PKCE hilang pada public client.

Autentikasi GraphQL:

- [ ] mutation dapat dicapai lewat GET (CSRF).
- [ ] batched query yang bypass otorisasi per operasi.

### Fase 3: otorisasi (BOLA / IDOR / BFLA)

BOLA, level objek:

- [ ] enumerasi id numerik: `/user/1` sampai `/user/2`.
- [ ] enumerasi UUID yang dikumpulkan dari response lain.
- [ ] ganti username atau email pada path dan body.
- [ ] replay dua sesi: sesi user A meminta objek milik user B. Bila tersedia, gunakan `diff_identity` dengan dua ID traffic yang direkam untuk membandingkan response. Tetapkan identitas pengujian, kepemilikan resource, dan permission yang diharapkan secara terpisah; response HTTP 200 yang cocok atau body yang mirip saja tidak membuktikan BOLA. Burp Autorize atau diff response manual tetap menjadi opsi.

BFLA, level fungsi:

- [ ] user standar memanggil endpoint admin.
- [ ] pertukaran HTTP method: GET ke PUT, PATCH, DELETE.
- [ ] downgrade versi: `/v2/admin` ke `/v1/admin`.
- [ ] injeksi operasi batch: tambahkan id admin ke body bulk.

### Fase 4: khusus GraphQL

- [ ] introspeksi yang mengekspos detail schema yang seharusnya disembunyikan.
- [ ] overload alias (puluhan alias dalam satu query) dan batched query sebagai amplifikasi komputasi, dalam budget dampak.
- [ ] pesan error field suggestion yang membocorkan nama schema.
- [ ] GraphiQL atau playground yang terekspos tanpa autentikasi.
- [ ] nesting dalam sebagai vektor resource exhaustion, dalam budget dampak.
- [ ] mode trace atau debug yang mengembalikan metadata.

### Fase 5: validasi input REST

- [ ] pertukaran HTTP method pada setiap endpoint.
- [ ] manipulasi Content-Type: JSON ke XML ke multipart (XXE bila XML diterima).
- [ ] injeksi operator NoSQL: `{"username": {"$gt": ""}}`.
- [ ] SSRF lewat parameter yang menerima URL (webhook, impor avatar, fetcher).
- [ ] polusi parameter HTTP: `?role=user&role=admin`.
- [ ] mass assignment: `is_admin: true` ditambahkan ke body request.

### Fase 6: logika bisnis dan pengujian diferensial

- [ ] diff v1 terhadap v2 dari API yang sama: perubahan status code, field yang dihapus, regresi latency.
- [ ] matriks role: admin, user, readonly lewat workflow yang sama.
- [ ] manipulasi kupon, kredit, dan harga pada akun pengujian.
- [ ] race TOCTOU dengan beberapa request konkuren.

### Fase 7: WebSocket

- [ ] penemuan endpoint (handshake upgrade).
- [ ] injeksi pesan, prototype pollution lewat frame.
- [ ] penanganan pesan berukuran berlebih.
- [ ] type confusion pada payload frame.
- [ ] pembajakan WebSocket lintas situs (CSWH).

### Fase 8: kebingungan kepercayaan rate-limit

- [ ] spoofing header: `X-Forwarded-For`, `X-Real-IP`, dilaporkan sebagai temuan trust boundary, jangan pernah diperbesar volumenya.
- [ ] varian path: `/api/`, `/api`, `/Api/`, `/API/` yang melewati limiter berbasis path.
- [ ] temuannya berupa mekanisme bypass itu sendiri; jangan demonstrasikan di bawah load.

### Fase 9: paparan data

- [ ] field response di luar yang dirender UI (bandingkan response API dengan halamannya).
- [ ] enumerasi pagination: `?page=1&limit=10000`.
- [ ] pesan error yang membocorkan stack trace, path internal, atau SQL.
- [ ] traversal bersarang GraphQL yang mencapai data tanpa otorisasi.
- [ ] file spec yang mengekspos endpoint internal.

### Fase 10: serah terima regresi

- [ ] simpan setiap temuan yang terkonfirmasi sebagai request yang dapat di-replay (perintah curl atau artefak HAR) agar retest dan reporter dapat memverifikasi ulang.
- [ ] tandai temuan mana yang aman dijalankan ulang dan mana yang sekali jalan (bergantung pada nonce atau state).

## Peralatan

| Alat | Penggunaan | Catatan |
|---|---|---|
| curl + jq | replay request dan pembuatan diff | selalu tersedia |
| jwt_tool | serangan JWT otomatis | dapat diinstal via pip; verifikasi sebelum digunakan |
| ffuf, kiterunner | brute force endpoint | daftar bawaan di `/opt/wordlists/` dalam image (`./wordlists/` secara lokal): `common.txt` untuk penemuan konten, `api.txt` untuk path API, `subdomains.txt` untuk fuzz vhost, `params.txt` untuk `?FUZZ=`; tier komunitas yang lebih besar (`./wordlists/upstream/*.txt`) mengharuskan operator menjalankan `wordlists/fetch-seclists.sh` (`--small`/`--medium`/`--full`) di host sebelumnya. Jangan panggil `fetch-seclists.sh` dari dalam container (`/opt/wordlists` dimiliki root dan tidak dapat ditulis oleh uid 10001) |
| Burp Autorize, AuthMatrix | diffing otorisasi dua sesi | hanya bila instance Burp tersedia |

Playbook upstream juga menyebut Vespasian, Entropy, Escape DAST, FireTail, dan api.sh. Anggap nama nama itu sebagai referensi sampai terverifikasi di environment ini, dan utamakan checklist manual daripada tooling yang belum terverifikasi.

## Pemeriksaan mandiri penyelesaian

- [ ] setiap fase yang dijalankan menghasilkan artefak (request, response, diff) di direktori kerja.
- [ ] setiap temuan access control dikonfirmasi dengan sesi atau role kedua.
- [ ] tidak ada isi laporan yang bergantung pada tool atau output yang tidak benar-benar Anda jalankan.
