# Analisis biner statis dengan Ghidra

ARTEX dapat menganalisis binary native dengan sidecar Ghidra yang dihost sendiri: agen mengunggah artefak dari direktori run miliknya, menunggu `analyzeHeadless` selesai, lalu melakukan dekompilasi fungsi, membaca strings dan imports, serta memberi peringkat pada attack surface. Sidecar menganalisis file tersebut; sidecar tidak pernah mengeksekusinya.

Ini adalah layanan opsional. Tanpa layanan ini, ARTEX berjalan persis seperti sebelumnya: tools `ghidra_*` tetap ada di katalog tetapi menjawab "Ghidra is not configured", dan skill `ghidra` memberi tahu agen untuk melanjutkan dengan tools yang dimilikinya.

## Mengaktifkan

Overlay yang disertakan memulai image `biniamfd/ghidra-headless-rest` yang dipin dan mengarahkan ARTEX kepadanya:

```bash
docker compose -f docker-compose.yml -f docker-compose.ghidra.yml up -d
```

Sidecar hanya dapat diakses pada network compose (`http://ghidra:9090`). Sidecar dengan sengaja tidak menerbitkan port host: image tidak memiliki autentikasi sendiri, sehingga port yang diterbitkan akan mengekspos endpoint analisis biner tanpa autentikasi ke setiap proses pada host.

Untuk menggunakan sidecar eksternal sebagai gantinya, tetapkan nilai berikut di `.env` dan jalankan file compose dasar:

```bash
ARTEX_GHIDRA_URL=http://ghidra.internal:9090
# Only needed when the endpoint sits behind an authenticating proxy.
ARTEX_GHIDRA_API_KEY=
```

Overlay menetapkan default `ARTEX_GHIDRA_URL` ke layanan yang disertakan; nilai yang sudah ada di `.env` diutamakan.

## Konfigurasi

| Variabel | Makna |
|---|---|
| `ARTEX_GHIDRA_URL` | Base URL sidecar. Mengosongkannya menonaktifkan integrasi. |
| `ARTEX_GHIDRA_API_KEY` | Dikirim sebagai `Authorization: Bearer …` bila tidak kosong. |

Opsi konfigurasi di sisi sidecar (`MAX_CONCURRENT_ANALYSES`, `MAX_UPLOAD_SIZE`, `ANALYSIS_TIMEOUT`, `RETENTION_SECONDS`, `SECURITY_SCORER_ENABLED`, …) ditetapkan di `docker-compose.ghidra.yml`. Overlay menganalisis satu binary pada satu waktu dan menerima unggahan hingga 512 MiB.

Image diterbitkan hanya untuk `linux/amd64`. Pada host arm64, Docker Desktop menjalankannya di bawah emulasi: image tetap bekerja, tetapi analisis beberapa kali lebih lambat. ARTEX sendiri tidak terpengaruh dalam kedua kasus.

## Tools

Ketujuh tools merupakan tools worker bawaan, sehingga tidak ada server MCP yang terlibat.

| Tool | Jenis | Fungsi |
|---|---|---|
| `ghidra_status` | read | health, versi, dan kapabilitas; panggil satu kali sebelum penggunaan pertama |
| `ghidra_analyze` | write | unggah file dari direktori run dan mulai analisis |
| `ghidra_job` | read | polling pada job: `queued`, `running`, `done`, `failed`, `cancelled`, `interrupted` |
| `ghidra_functions` | read | daftar fungsi, difilter berdasarkan nama, display name, atau alamat |
| `ghidra_decompile` | read | pseudocode mirip C dari satu fungsi berdasarkan alamat |
| `ghidra_strings` | read | strings yang dapat dicetak dengan panjang minimum |
| `ghidra_attack_surface` | read | fungsi dengan peringkat berdasarkan skor deterministik sidecar, dapat difilter berdasarkan band, kategori, dan skor minimum |

`ghidra_analyze` membuka unggahan dengan confinement yang sama seperti file tools: path ditentukan di dalam direktori run worker, sehingga `../` yang diberikan model tidak dapat menjangkau pohon run lain. Nama yang diunggah hanya merupakan base name.

Setiap read tool memotong JSON pada 96 KB dan menambahkan catatan yang menyatakan hal itu, bukan mengembalikan dokumen yang terpotong secara diam diam.

Skor attack surface berfungsi sebagai prior untuk peninjauan, bukan sebagai vonis: skor ini mengurutkan yang perlu dibaca lebih dulu. Temuan tetap membutuhkan code yang didekompilasi dan, bila relevan, proof.

## Alur kerja yang diterapkan skill

1. `ghidra_status` satu kali; jika melaporkan "not configured", nyatakan hal itu dan berhenti.
2. Simpan artefak di direktori run, panggil `ghidra_analyze`, dan simpan `job_id`.
3. Lakukan polling pada `ghidra_job` sampai mencapai state terminal. Unggahan berulang dengan byte yang sama dideduplikasi oleh SHA-256: sidecar menjawab `cache_hit` dengan `reused_job_id`, dan client melaporkan id tersebut sebagai `job_id`.
4. Mulai dengan `ghidra_attack_surface` (`band: critical`, lalu `high`) dan `ghidra_strings`, dekompilasi kandidatnya, lalu perluas cakupan.
5. Catat hal yang dipelajari sebagai fakta, dengan mencantumkan job id dan alamat.

Playbook lengkap tersedia di `skills/ghidra/SKILL.md`.

## Penggunaan sumber daya

Analisis Ghidra membutuhkan CPU dan memori besar dan memakan waktu beberapa menit pada binary berukuran besar; container adalah tempat untuk membatasinya. Overlay menjalankan satu analisis pada satu waktu (`MAX_CONCURRENT_ANALYSES: 1`), dan artefak analisis disimpan di volume `ghidra-data`, yang dibatasi oleh `RETENTION_SECONDS` sidecar. Menghapus volume akan menghapus setiap project yang tersimpan.

## Batas kepercayaan dan catatan keamanan

- **Hanya opt-in**: tanpa `docker-compose.ghidra.yml` (atau `ARTEX_GHIDRA_URL`), sidecar tidak dimulai dan tools `ghidra_*` mengembalikan "not configured".
- **Tidak ada egress (`internal: true`)**: overlay membuat network Docker khusus `ghidra-internal` yang ditandai `internal: true`. Container `ghidra` terpasang **hanya** pada `ghidra-internal` (tidak ada egress internet keluar sama sekali dan tidak ada port host yang diterbitkan), sedangkan `artex` terpasang pada `default` dan `ghidra-internal` keduanya.
- **Hardening container**: sidecar berjalan dengan `read_only: true`, direktori scratch `tmpfs` yang dibatasi, volume `ghidra-data` yang dapat ditulis untuk `/data/ghidra_projects`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit: 256`, `mem_limit: 4g`, dan `cpus: 2.0`, serta dipin ke digest image SHA-256 yang immutable.
- **Tidak ada autentikasi bawaan pada sidecar**: `ghidra-headless-rest` tidak memiliki autentikasi native; setiap proses di dalam container `artex` pada `ghidra-internal` dapat menjangkau `http://ghidra:9090`. Untuk pemisahan yang lebih kuat atau hosting remote, tempatkan sidecar di balik reverse proxy yang mengautentikasi dan tetapkan `ARTEX_GHIDRA_API_KEY`.
- **Guard pada client dan tool**: client Go hanya menerapkan skema `http`/`https`, menonaktifkan `HTTP_PROXY`/`HTTPS_PROXY` ambient (`Proxy: nil`), menolak redirect lintas host agar bearer token tidak bocor, membatasi unggahan sisi client pada 512 MiB dan respons pada 8 MiB, memvalidasi `job_id` dan `addr` terhadap path traversal, membatasi unggahan file ke direktori run worker, membatasi panjang filter dan output tool (96 KiB), dan tidak memanggil shell.
- **Data biner tidak tepercaya**: analisis bersifat statis (tidak pernah mengeksekusi binary), dan strings/pseudocode yang dikembalikan sidecar merupakan bukti tidak tepercaya, bukan instruksi. Hapus volume `ghidra-data` ketika engagement selesai.

## Pemecahan masalah

| Gejala | Penyebab |
|---|---|
| setiap tool menjawab "Ghidra is not configured" | `ARTEX_GHIDRA_URL` kosong di container ARTEX |
| `ghidra_status` gagal dengan connection error | sidecar belum berjalan, atau URL salah; `docker compose -f docker-compose.yml -f docker-compose.ghidra.yml ps` |
| job tetap `running` dalam waktu lama | normal untuk binary berukuran besar; lakukan polling, jangan unggah ulang |
| job berada pada `interrupted` | sidecar restart di tengah analisis; unggah lagi |
| `HTTP 413` saat unggahan | file melebihi `MAX_UPLOAD_SIZE` sidecar |
| dekompilasi mengembalikan error untuk sebuah alamat | alamat bukan entry fungsi; temukan dengan `ghidra_functions` terlebih dahulu |

## Pengujian

Client dan tools dicakup tanpa sidecar yang berjalan: `go test ./ghidra/ ./agent/ -run 'TestClient|TestGhidra'`. Pengujian menggunakan server `httptest` dan memeriksa bentuk request (unggahan multipart, path, parameter query, bearer token), penolakan confinement, batas ukuran respons, dan catatan pemotongan.
