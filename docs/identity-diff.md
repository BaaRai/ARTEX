# Membandingkan traffic pengujian otorisasi

`diff_identity` membandingkan dua pertukaran HTTP yang sudah direkam
selama pengujian terotorisasi dengan sesi yang berbeda. Alat ini membantu
menyelidiki masalah otorisasi tingkat objek dan tingkat fungsi tanpa
mengambil target lagi. Alat ini tersedia bersama alat traffic lain saat
capture diaktifkan dan secara default terikat ke worker; binding untuk
agent tetap dapat dikonfigurasi di System → Tools.

```json
{"baseline_id":"1700000000-0001","comparison_id":"1700000000-0002"}
```

Rekam baseline menggunakan akun yang memiliki resource pengujian, dan
rekaman pembanding menggunakan akun pengujian lain atau tanpa sesi,
dengan method, URL, dan body yang sama. Temukan ID keduanya dengan
`traffic_search`, lalu panggil `diff_identity`. Hasil yang dikembalikan:

- ID evidence dan kode status dari keduanya.
- `request_matches`: apakah method, URL, header non-kredensial, dan body
  request yang lengkap cocok.
- `credentials`: `same`, `different`, atau `not_observed`, berdasarkan
  hanya pada header Authorization, Cookie, dan X-API-Key yang terekam.
  Nilainya tidak pernah dikembalikan.
- `body_equal`: kesetaraan response yang lengkap, dengan mengabaikan
  whitespace JSON dan urutan key. ID JSON numerik yang besar tetap
  mempertahankan presisinya.
- `changed_json_fields`: paling banyak 20 nama field JSON tingkat atas
  yang berubah, tanpa nilainya. `fields_truncated` menandai nama yang
  dihilangkan atau dipersingkat.
- `limitations`: evidence yang tidak lengkap, request yang berbeda,
  kemungkinan sesi yang kedaluwarsa, rewrite oleh proxy, atau handshake
  stream. Kesetaraan body dihilangkan untuk capture yang tidak lengkap
  atau telah ditulis ulang.

Body inline, body berbasis blob, dan body legacy menggunakan evidence
reader yang sudah ada. Body request, body response, dan body response
yang telah didekompresi masing-masing dibatasi 1 MiB. Response Gzip,
zlib (deflate), dan Brotli didekode; encoding yang rusak atau tidak
didukung dilaporkan sebagai limitations, bukan dibandingkan sebagai
konten parsial.

Credentials yang berbeda tidak membuktikan pengguna yang berbeda.
Tetapkan identitas akun, kepemilikan resource, dan permission yang
diharapkan secara terpisah. Konten publik yang sama, halaman login, dan
pasangan response HTTP 200 bukan bukti akses tanpa otorisasi. Periksa
request/response yang sebenarnya dengan `traffic_get`/`traffic_blob`
dan kaitkan evidence yang relevan melalui workflow finding yang sudah
ada. Perbandingan ini tidak pernah menetapkan verdict kerentanan,
memverifikasi finding, atau mengubah statusnya.

Workflow ini terinspirasi oleh
[`diff_identity`](https://github.com/failsafe-security/artex/blob/main/traffic/traffic.go)
dari FailSafe ARTEX, dan diimplementasikan di sini menggunakan interface
evidence dan tool catalog ARTEX yang sudah ada.
