# Telusuri katalog VEDAS lokal

CLI operator opsional ini mencantumkan provenance signature, memeriksa digest file, dan membaca metadata Nuclei yang dipilih. ID template duplikat tetap disimpan sebagai entri terpisah dan tabrakannya ditandai. Katalog berjalan sebagai perintah sekali jalan dan tidak menjalankan server ARTEX.

Siapkan revisi Git VEDAS yang sudah ditinjau di luar direktori data ARTEX, workspace tugas, dan path template resmi. Dari checkout VEDAS lokal tepercaya, gunakan direktori staging baru dan SHA commit lengkap yang sudah ditinjau.

```sh
revision=3a39c1dc807a3330fb3f2748fe734d0527304bc1
snapshot="$CATALOG_ROOT/$revision"
mkdir "$snapshot"
git -C "$VEDAS_CHECKOUT" archive "$revision" LICENSE NOTICE nuclei suricata |
  tar -x -C "$snapshot"
(
  cd "$snapshot"
  printf '%s\n' "$revision" > .revision
  find nuclei suricata -type f \( -name '*.yaml' -o -name '*.yml' -o -name '*.rules' \) -print |
    LC_ALL=C sort | xargs -r -d '\n' sha256sum > SHA256SUMS
)
artex -vedas-catalog-root "$CATALOG_ROOT" -vedas-revision "$revision" \
  -vedas-query CVE-2026 -vedas-limit 20
```

Pertahankan tree yang di-stage agar dimiliki operator dan read-only bagi proses yang menelusurinya. Untuk container, bind tree tersebut sebagai read-only dalam pemanggilan sekali jalan terpisah. Jauhkan tree dari mount panel dan worker yang berjalan lama. Stage revisi baru di direktori baru sebelum memilihnya. Pilih revisi sebelumnya untuk rollback. Pertahankan MIT LICENSE dan NOTICE dari VEDAS pada setiap snapshot. Tidak ada signature upstream yang disertakan di ARTEX.

Manifest mencantumkan nilai SHA-256 huruf kecil dan path relatif yang dipisahkan oleh dua spasi dan diurutkan berdasarkan path. Manifest memverifikasi byte yang di-stage terhadap digest yang disiapkan operator. Provenance bergantung pada checkout lokal tepercaya dan proses staging. Manifest yang malformed, sumber yang hilang, atau revisi yang tidak kompatibel akan menggagalkan perintah. File satu per satu yang tidak dapat dibaca atau malformed dilaporkan beserta status validasinya. Gunakan `next_offset` yang dikembalikan dengan query dan snapshot yang sama. Record Suricata berupa metadata tingkat file. Status katalog mencatat pemeriksaan digest dan parsing metadata. VEDAS memperingatkan bahwa konten yang dihasilkan memerlukan pengujian logis dan peninjauan manusia.

Worker terisolasi hanya menerima workspace tugasnya. ARTEX tidak memiliki record persetujuan per template yang ditegakkan oleh worker, jadi katalog ini tidak memiliki aksi import atau aktivasi. Jalankan ARTEX seperti biasa tanpa flag katalog untuk terus menggunakan template resmi bawaan.

## Menghubungkan layanan MCP independen

ARTEX juga mendukung server MCP yang diterapkan secara independen melalui konfigurasi System MCP yang sudah ada. Pilih transport HTTP dan sediakan endpoint Streamable HTTP privat layanan tersebut. Konfigurasikan header otorisasi bearer apa pun melalui penanganan secret yang sudah ada. Pastikan panel dapat menjangkau layanan di jaringan privatnya dan layanan mengizinkan header Host dari panel. Ikuti panduan autentikasi dan TLS dari operator layanan.

Pengecualian loopback `ARTEX_MCP_ALLOW_LOCAL=1` yang sudah ada memengaruhi semua koneksi MCP untuk panel dan hanya boleh diaktifkan secara sengaja. Persetujuan tool ARTEX normal, cakupan tugas, dan isolasi worker tetap berlaku. Inspeksi katalog dan koneksi MCP bersifat independen. Keduanya tidak mengimpor atau mengaktifkan signature.
