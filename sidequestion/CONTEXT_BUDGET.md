# Percakapan sampingan dan budget konteks

Perbaikan 2026-09-11. Implementasi awal memperlakukan jumlah karakter JSON permintaan langsung sebagai token dan mewarisi reservasi output 32K dari tugas utama, sehingga snapshot dengan banyak HTML, JS, dan hasil tool dapat menolak pertanyaan sampingan normal terlalu dini.

## Tinjauan implementasi open source

- [konteks sampingan Grok CLI](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/agent/agent.ts#L739): mengambil potongan dari teks user dan assistant terkini, dengan budget karakter sekitar 2000 dan paling banyak 400 karakter per entri. Jalur ini tidak memelihara riwayat Q&A sampingan yang berkelanjutan.
- [permintaan independen Grok CLI](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/utils/side-question.ts): sinyal pembatalan independen; output dibatasi 2048 token saat model mendukungnya; tidak ada tool yang disediakan.
- [compaction sesi utama Grok CLI](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/agent/compaction.ts): memperkirakan jumlah token, mempertahankan konten terkini, menggabungkan konten baru ke ringkasan lama, dan menangani pemotongan lintas turn.
- [compaction sesi OpenCode](https://github.com/anomalyco/opencode/blob/b3f1a96c6dd7adeb28b36dd11add1998fc84d67b/packages/core/src/session/compaction.ts): estimasi permintaan penuh, reservasi output/buffer, konten terkini plus ringkasan bergulir, permintaan ringkasan tanpa tool; implementasi tersebut secara default menggunakan budget konten terkini 8000 dan batas output ringkasan 4096 token.
- [pemulihan overflow OpenCode](https://github.com/anomalyco/opencode/blob/b3f1a96c6dd7adeb28b36dd11add1998fc84d67b/packages/core/src/session/runner/llm.ts): pemulihan overflow hanya dicoba ketika output assistant belum dimulai; panggilan hasil pemulihan tidak masuk kembali ke jalur pemulihan overflow yang sama.

ARTEX meminjam budget output independen, konten terkini plus ringkasan bergulir, dan pemulihan terbatas. ARTEX mempertahankan pesan terstruktur dan pasangan tool dari norma v0.3.6, tidak menyalin excerpt teks ala Grok, dan tidak menulis event compaction sesi utama OpenCode ke transkrip utama ARTEX.

## Budget permintaan dan eksekusi

- Pesan menggunakan estimasi byte UTF-8 per blok konten dari norma dengan margin 4/3; prompt sistem, skema tool, dan overhead framing pesan juga dihitung. Estimasi ini bukan jumlah token persis dari model.
- Output sampingan secara default paling banyak 8192 token dan tidak pernah melebihi batas output yang sudah ditetapkan di konfigurasi utama. Environment variable layanan `ARTEX_BTW_MAX_OUTPUT_TOKENS` dapat menetapkan batas 256 sampai 32768; variabel ini tidak mengubah model default produk atau parameter tugas utama.
- Budget input adalah context window dikurangi batas output dan margin keamanan; window yang tidak diketahui menggunakan default platform 200K. Margin keamanan adalah 5% dari window, dengan minimum 128 dan maksimum 8192 token.
- Pertukaran Q&A yang berhasil dimuat dalam urutan ordinal menaik, paling banyak 20 per batch. Paling banyak 20 pertukaran dipertahankan verbatim, dengan budget token paling banyak 1/4 dari budget input dan tidak lebih dari 16K.
- Pertukaran overflow dilipat ke dalam ringkasan bergulir. Ringkasan membawa provenance historis dan waktu konteks; jawaban assistant historis tidak setara dengan bukti tool baru, dan snapshot utama terbaru diutamakan jika terjadi konflik.
- Ketika konteks utama masih terlalu panjang, hanya pesan lama dalam salinan yang diringkaskan, dengan mempertahankan paling banyak 8K token konten terkini; titik potong tidak pernah memisahkan tool call dari hasilnya. Satu grup berukuran terlalu besar masuk ke ringkasan secara utuh.
- Input ringkasan dibagi per chunk dengan aman untuk UTF-8 sesuai window tersisa aktual, dengan batas output 2048 token; ringkasan kosong, truncation, tool call, atau kelebihan dari budget ringkasan tidak pernah ditulis ke cache. Satu pertanyaan sampingan membuat paling banyak 12 panggilan ringkasan, dengan timeout 120 detik yang sama; mencapai batas tersebut gagal secara eksplisit tanpa looping tanpa akhir.
- Jika model pertama kali mengembalikan context overflow dan belum mengeluarkan teks atau tool call, coba ulang paling banyak satu kali setelah reduksi lebih lanjut; jika ukuran estimasi tidak berkurang, pemulihan berhenti segera. Error model lain dan output streaming parsial tidak memicu pemulihan ini.
- Semua usage yang diperoleh, termasuk ringkasan, percobaan gagal, dan usage saat pembatalan, terakumulasi pada permintaan sampingan yang sama. Ketika provider tidak mengembalikan usage, hanya nol yang dapat dicatat; estimasi tidak boleh disamarkan sebagai usage aktual.

## Persistensi dan UI

`side_question_sessions.memory` menyimpan ringkasan Q&A lama, ordinal yang tercakup, dan ringkasan konteks utama yang di-cache berdasarkan identitas snapshot. `side_question_requests.context_info` menyimpan fase persiapan, jumlah aktual pertukaran yang diputar ulang, usage ringkasan, dan estimasi budget.

Ringkasan hanya disimpan ketika permintaan asli masih berjalan dan generasi cleanup cocok; pembersihan juga mengosongkan cache, dan penulisan terlambat tidak menghidupkan kembali data yang telah dibersihkan. Snapshot baru tidak menggunakan ulang ringkasan snapshot lama. Field ringkasan diarsipkan bersama arsip tugas v3; ketika memulihkan arsip v3 lama yang tidak memiliki field tersebut, objek kosong diisi; v1/v2 tetap kompatibel.

POST menerima dan mengembalikan permintaan terlebih dahulu; persiapan dan kompresi berjalan di background tanpa menahan admission lock atau transaksi database. SSE/riwayat menampilkan fase menyiapkan, mengorganisasi Q&A, mengompresi salinan, dan menjawab; kegagalan kompresi disimpan sebagai status terminal gagal dari permintaan sampingan tersebut. Frontend mempertahankan error dan memulihkan draft pertanyaan yang gagal alih alih menutupi kotak input dengan notifikasi mengambang; polling riwayat tidak lagi menghapus error submit.

## Catatan validasi

- Replay 19/20/21/50 pertukaran, retensi kesimpulan lama sebelum 20 pertukaran, penggunaan ulang summary-cache lintas restart: tes otomatis lulus.
- Jawaban Tiongkok yang terlalu panjang dan konteks kode, budget permintaan per chunk, pairing tool, imutabilitas snapshot, invalidasi cache snapshot baru: tes otomatis lulus.
- Ringkasan gagal/dibatalkan/terpotong/terlalu besar/mengembalikan tool, race saat clear, batas panggilan, satu pemulihan overflow dan tidak ada retry untuk stream parsial: tes otomatis lulus.
- Pagination PostgreSQL mandiri, restart, arsip v1/v2/v3, pemulihan arsip metadata budget dan summary cache, v3 lama tanpa field baru, 20 sesi induk berbagi empat slot konkurensi: lulus.
- Build layanan kandidat Go, pemeriksaan TypeScript frontend, pemeriksaan Biome pada komponen yang diubah, dan build produksi Next.js di direktori terpisah: lulus.
- Browser bawaan menggunakan fixture UI mandiri untuk memverifikasi pada 1280×720 dan 390×844 fase pengorganisasian, pemberitahuan cakupan ringkasan, pemulihan draft setelah kegagalan, tidak adanya notifikasi error mengambang, tidak adanya overflow horizontal, dan tidak adanya error konsol. Fixture sementara telah dihapus.
- Replay read-only dari snapshot Worker yang sudah ada di mesin ini berhasil melewati pemeriksaan budget baru; misalnya, snapshot 293085 karakter milik Worker #3 tidak lagi ditolak secara keliru oleh penghitungan karakter lokal. Butir ini tidak melakukan panggilan model eksternal apa pun.
- Tes percakapan nyata yang akan mengirim snapshot Worker pribadi ke Grok kali ini ditolak oleh peninjauan auto-approval, tidak dieksekusi, dan tidak dihitung sebagai lulus.
- 2026-09-11 00:37: backend lokal dimulai ulang atas permintaan pengguna, dengan mempertahankan database, direktori data, dan konfigurasi login asli. File yang berjalan dan binary kandidat memiliki SHA-256 identik; `/api/health` mengembalikan OK dari backend maupun proxy frontend.

Perintah validasi (hanya database uji mandiri):

```sh
go test -race ./sidequestion ./db ./server -run 'TestSide|TestCheckpoint|TestSnapshot|TestBuildRequest|TestService|TestMainSide|TestTaskArchive' -count=1
go build ./cmd/artex
npx tsc --noEmit
npm run build -- --webpack
```

Build produksi frontend menggunakan salinan mandiri untuk menghindari penimpaan `.next` dari pratinjau saat ini. Layanan kandidat berada di `/private/tmp/artex-btw-budget-candidate`, disalin ke `/private/tmp/artex-btw-preview/artex` dan dimulai; binary asli dicadangkan sebagai `artex.before-context-budget` di direktori yang sama.
