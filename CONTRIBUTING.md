# Berkontribusi

[Deutsch](CONTRIBUTING.de.md)

## Kontribusi pertama

- **Bagikan masukan.** Periksa [issue terbuka](https://github.com/BaaRai/ARTEX/issues) untuk masalah atau usulan yang sama dan tambahkan detail baru di sana. Untuk ide baru, jelaskan apa yang ingin dilakukan dan apa yang akan mempermudahnya.
- **Laporkan masalah.** Sertakan reproduksi singkat dan lingkungan yang relevan. Untuk masalah UI, screenshot yang sudah dibersihkan dan versi browser dapat membantu. Hapus kredensial, URL privat, dan data tugas yang sensitif sebelum mempostingnya.
- **Laporkan masalah keamanan.** Jangan buat issue publik untuk kerentanan. Ikuti [SECURITY.md](SECURITY.md) untuk melaporkannya secara privat.
- **Kirim perubahan kecil.** Koreksi dokumentasi atau peningkatan UI yang terfokus merupakan awal yang baik. Periksa [pull request terbuka](https://github.com/BaaRai/ARTEX/pulls) untuk pekerjaan yang tumpang tindih dan rujuk issue yang relevan di PR agar pembaca dapat menemukan diskusinya.

## Pull request

- **Maksimal 7 pull request terbuka per kontributor.** Repositori menerapkan batas ini melalui batas pembuatan pull request GitHub, termasuk draft: setelah mencapai batas, tutup atau gabungkan satu pull request sebelum membuka yang lain. Peninjauan dilakukan manual, satu perubahan pada satu waktu, sehingga kumpulan perubahan yang lebih besar membuat antrean sulit dikelola dan memperlambat semua orang, termasuk Anda. Jika ada lebih banyak perubahan yang mengantre, buat satu issue yang mencantumkannya dan tunggu pull request saat ini selesai ditinjau.
- **Satu perubahan terfokus per PR.** Jika suatu perubahan memiliki bagian yang independen, pecah menjadi beberapa PR kecil dan jelaskan dalam deskripsi masing-masing apa yang menjadi ketergantungan bagian lainnya.
- **Jaga agar setiap PR tetap mudah ditinjau.** Pecah bagian yang independen dan jelaskan dalam deskripsi masing-masing apa yang menjadi ketergantungan bagian lainnya. Targetkan satu perubahan yang koheren per PR, bukan jumlah baris yang sembarang. Perubahan mekanis yang besar (file lokalisasi, dokumentasi, kode hasil generate, fixture pengujian) tidak masalah jika pemeriksaan paritas kunci, pemeriksaan skema, atau pengujian memverifikasinya. Jelaskan cara memverifikasinya. Jika PR terlalu besar untuk ditinjau atau diaudit secara andal, PR tersebut diparkir dengan label `feature` dan Anda diminta memecahnya berdasarkan subsistem. Unit peninjauan adalah PR, bukan fitur.
- **Perubahan keamanan, konkurensi, dan basis data tetap kecil.** Perubahan tersebut ditinjau baris demi baris, dengan audit otomatis sebelum penggabungan. Pecah sejak awal dan jaga bagian yang berisiko tetap terpisah.
- **Setiap PR mendapat jawaban pertama.** PR yang diparkir tetap terbuka. Tangani permintaan pemecahan dan minta peninjauan lagi. PR duplikat atau yang sudah tergantikan ditutup beserta alasan dan nomor PR penggantinya.
- **Yang lebih dulu mengajukan didahulukan untuk pekerjaan yang tumpang tindih.** Jika dua PR atau lebih menangani issue yang sama atau perbaikan yang sama, PR yang paling awal mendapat kesempatan pertama. Tuliskan temuan peninjauan pada PR tersebut dan beri penulisnya waktu untuk menindaklanjuti. Gabungkan duplikat yang lebih baru, atau buat pengganti dari sisi maintainer, hanya jika PR yang lebih awal ditinggalkan atau tidak dapat diperbaiki. Saat menggantikannya, sebutkan hal itu dalam komentar penutup dan cantumkan kredit untuk penulis aslinya.
- **Jelaskan perubahan.** Sebutkan masalahnya, perubahan perilakunya, dan hal yang telah diuji. Pull request tanpa deskripsi merupakan permintaan perubahan.
- **Dukungan provider tetap bersifat generik.** Endpoint apa pun yang kompatibel dengan OpenAI atau Anthropic dapat digunakan melalui profil model. Kenyamanan khusus provider dimasukkan sebagai preset netral (nama dan URL dasar) atau resep di dokumentasi, tanpa logo vendor, kode promosi, endpoint vendor yang sudah tertanam, atau variabel lingkungan khusus vendor. Format wire baru memerlukan migrasi skema, pengujian simpan dan muat profil, serta pengujian koneksi langsung.

## Memeriksa aplikasi web

Gunakan Node 22 dan jalankan `bash scripts/verify.sh --web-only --keep-going` dari
root repositori. Langkah ini memeriksa TypeScript dan menjalankan setiap
skrip `test:*` di `web/package.json`. Ringkasan kegagalan mencantumkan
perintah untuk menjalankan ulang setiap pemeriksaan yang gagal. Hilangkan
`--keep-going` untuk berhenti pada kegagalan pertama.

Tambahkan `--full` untuk Biome dan build statis. Gunakan checkout dengan
akhiran baris LF untuk Biome dan shell POSIX untuk build statis. Untuk
mereproduksi instalasi CI yang bersih, jalankan `(cd web && npm ci)` terlebih
dahulu. Verifier menggunakan ulang `web/node_modules` yang sudah ada kecuali
lockfile lebih baru.

Untuk setiap skrip `test:*` baru, tambahkan langkah `npm run test:…` yang
sesuai ke job `web` di `.github/workflows/ci.yml`. Jalankan
`bash scripts/test-verify.sh` untuk memeriksa bahwa perintah lokal dan CI
sesuai, tanpa memasang dependensi.

## Memeriksa dependensi Go

Job CI utama dan build rilis menggunakan versi Go di `go.mod`. Sebelum build,
CI dan `scripts/verify.sh --go-only` menjalankan `go mod tidy -diff` untuk
melaporkan file modul yang kedaluwarsa dan `go mod verify` untuk memeriksa
cache modul yang diunduh apakah ada perubahan. Jika pemeriksaan pertama
menunjukkan diff, jalankan `go mod tidy` dengan versi Go proyek dan tinjau
perubahan pada `go.mod` dan `go.sum` secara bersamaan. Jika setiap baris
`go.sum` terlihat berubah dalam checkout Windows yang sudah ada, simpan file
tersebut dengan akhiran baris LF dan ulangi pemeriksaannya.

## Memperbarui pin image Docker

Dockerfile dan layanan PostgreSQL di `docker-compose.yml` menggunakan tag
yang mudah dibaca diikuti digest. Tinjau pin ini secara berkala untuk
pembaruan keamanan upstream. Saat memperbarui pin, jalankan
`docker buildx imagetools inspect <image>:<tag>` dan gunakan digest indeks
tingkat atas. Periksa bahwa indeks mencakup `linux/amd64` dan `linux/arm64`
sebelum mengusulkan pembaruan. Catat digest lama dan baru di PR agar
peninjau dapat memverifikasi perubahan.

## Laporan masalah

- Satu masalah per issue. Sertakan versi atau commit, apa yang dijalankan, dan hasil yang diharapkan.

## Keamanan

- Jangan buat issue publik untuk kerentanan pada ARTEX sendiri. Ikuti [instruksi pelaporan privat](SECURITY.md#reporting-a-vulnerability).
