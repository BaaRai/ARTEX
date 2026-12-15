# `/btw` Catatan validasi

Tanggal: 2026-09-10. Cabang: `codex/btw-side-question`. Baseline: `8dae851b9b622f2ff2631f332fde9719d0b16fba`.

Database uji PostgreSQL mandiri dan direktori data digunakan; kredensial model asli hanya disuntikkan ke lingkungan uji mandiri, tidak ditulis ke kode atau catatan ini, dan model default produk tidak diubah. Go 1.26.3, norma v0.3.6, Next.js 16.2.9.

Percakapan model asli, objek yang dikembalikan, asersi engineering, dan teks ulasan Qwen mentah disimpan di [validation-2026-09-10.json](validation-2026-09-10.json); file ini tidak berisi kredensial API.

## Pemeriksaan engineering

| Area | Hasil | Bukti |
| --- | --- | --- |
| Pesan terstruktur, deep copy argumen tool | Lulus | `TestCheckpointDeepCopyAndBoundaries` |
| Permintaan summary / compaction tidak menimpa, balasan lengkap dan status terminal diterbitkan, balasan parsial dikecualikan | Lulus | `TestCheckpointDeepCopyAndBoundaries`, `TestSnapshotExcludesPartialStreamAndSelectsPoolMember` |
| Identitas anggota pool model aktual | Lulus | `TestSnapshotExcludesPartialStreamAndSelectsPoolMember` |
| Pairing tool, replay 20 exchange, pemangkasan budget, dan error overflow | Lulus | `TestBuildRequestCompactionToolPairingAndBudget` |
| Paralelisme main/side, isolasi pembatalan dua arah | Lulus | Blocking provider, `TestMainSideConcurrencyAndIndependentCancellation` |
| Tidak ada eksekusi tool, streaming / non-streaming, usage sudah ada saat gagal | Lulus | `TestServiceNoToolsAndUsageOnFailure` |
| norma ChatAgent asli + tool Read lokal, isolasi transcript / aktivitas main | Lulus | `TestSideActualChatCheckpointToolResultAndTranscriptIsolation`, subkasus streaming dan non-streaming |
| Persistensi, pagination, idempotensi, jawaban parsial tetap tersimpan melewati restart | Lulus | `TestSideHistoryIdempotencyPagingAndRecovery` |
| Race clear vs. late-writer, penghapusan resource induk, perbandingan versi | Lulus | `TestSideClearLateWritersAndDeletedParent` |
| Arsip dan pemulihan MainAgent / Worker, v1/v2/v3 | Lulus | `TestSideTaskArchiveVersions` |
| Tiga antarmuka induk, autentikasi, kepemilikan resource, penghapusan logis Worker | Lulus | `TestSideHTTPGlobalLimitTaskWorkerAndDeletion`, `TestSideCheckpointPersistsBeforeAdmissionAndRestart` |
| Pertanyaan side berfungsi saat sesi main sibuk, reconnect / disconnect SSE independen, cancel, clear | Lulus | `TestSideHTTPBusyIsolationClearAndReconnect` |
| 1 bersamaan per sesi induk / 4 global | Lulus | Dua kasus `TestSideHTTP…` |
| Snapshot disimpan sebelum submission, pertanyaan dilanjutkan setelah restart, sesi lama tidak dapat memalsukan snapshot | Lulus | `TestSideCheckpointPersistsBeforeAdmissionAndRestart` |
| Penolakan untuk melanjutkan setelah konfigurasi cache dihapus atau model berubah | Lulus | `TestSideRejectsDeletedOrChangedCachedProfile` |
| Cancel sebelum arsip dan tunggu jawaban akhir serta usage tersimpan | Lulus | `TestSideTaskDrainPersistsBeforeArchive` |
| Usage dicatat hanya sekali dengan atribusi side ketika consumer streaming membatalkan lebih awal | Lulus | `TestSideUsageRecordedOnceOnConsumerCancellation` |
| Worker dipulihkan otomatis setelah restart / konteks runtime setelah deadline terus menerbitkan snapshot baru | Lulus | `TestSideRestoredWorkerRuntimePublishesNewCheckpoint` |
| Pemeriksaan race pada paket terkait | Lulus | Perintah di bawah |
| TypeScript dan build produksi | Lulus | `npx tsc --noEmit`, `npm run build` |
| Biome pada modul frontend baru | Lulus | `biome check`, 3 modul baru |

Dengan `ARTEX_PG_DSN` dikonfigurasi ke database sekali pakai terpisah, pemeriksaan otomatis dapat direproduksi (jangan arahkan ke database produksi):

```sh
go test -race ./agent ./db ./server ./sidequestion ./llmrec ./llmpool \
  -run 'Test(Side|Checkpoint|Snapshot|BuildRequest|Service|MainSide|CaptureRun|TaskArchive|CompleteForwards|StopIntent|CancelIntent)' -count=1
cd web
npx tsc --noEmit
npx biome check src/lib/side-questions.ts src/hooks/use-side-questions.ts src/components/side-question-workspace.tsx
npm run build
```

Regresi Go penuh tidak sepenuhnya hijau: paket `server` memiliki dua test lama yang gagal saat pembersihan direktori temp, keduanya melaporkan `TempDir RemoveAll … directory not empty`:

- `TestInheritedActivityDetailAndRelationDeletion`
- `TestTaskMetadataPatchReturnsRenameAndPin`

Setelah sumber diekspor dari baseline yang tidak diubah di atas dan paket `server` dijalankan ulang di lingkungan terisolasi yang sama, dua kegagalan pembersihan ini juga terulang. Pengujian baseline juga menunjukkan kegagalan asersi jumlah target node di `TestCoreTaskLifecyclePG`; regresi `server` final yang dimodifikasi tidak memiliki kegagalan asersi tersebut. Paket lain lulus, dan kasus terkait side-question serta pemeriksaan race dalam perubahan ini lulus. Masalah baseline tidak ditandai sebagai diterima untuk perubahan ini, dan asersi yang ada tidak diubah untuk menyembunyikan masalah.

Build Next.js mencetak peringatan inferensi multiple-lockfile / workspace-root yang sudah ada; build selesai dan semua halaman berhasil dibuat.

## Pemeriksaan browser

Menggunakan Codex In-app Browser, yang terhubung ke layanan Go lokal mandiri dan server dev Next.js. Langkah otomatisasi manual berikut diselesaikan di desktop dan layar sempit 390 × 844, dengan memeriksa screenshot dan log browser:

- Mengetik `/btw` saat chat reguler sedang berjalan; konten utama dan pertanyaan side tampil bersamaan; sidebar desktop berfungsi.
- Tindak lanjut berurutan; setelah pertanyaan side dihentikan, bagian yang sudah dibuat tetap tersimpan; alur utama berlanjut.
- Permintaan berlanjut saat panel tertutup, dan jawaban yang selesai dipulihkan saat panel dibuka kembali; setelah halaman disegarkan, `/btw` kosong memulihkan riwayat.
- Input, tombol, riwayat, dan aksi tutup Drawer pada layar sempit berfungsi, tanpa overflow horizontal.
- Clear menggunakan dialog konfirmasi; setelah pembersihan, riwayat hilang sementara transcript utama dan snapshot tetap tersimpan.
- Task MainAgent dan dua Worker masing-masing mengajukan pertanyaan dan dapat diganti satu sama lain; label agen dan riwayatnya tidak saling tercampur.
- Fixture model lokal yang memblokir membuat Worker tetap berjalan; mengirim `/btw` dari kotak input utama Worker, lalu menghentikan pertanyaan side, Worker masih tampil berjalan secara live dengan tombol pause sendiri, dan pertanyaan side menyimpan jawaban parsial.
- Log error / peringatan browser kosong.

Fixture yang dapat dikendalikan digunakan untuk memverifikasi waktu konkurensi secara tepat tanpa bergantung pada kecepatan output model asli. Saat debugging, dua pemeriksaan runtime Worker tidak membentuk jendela konkurensi yang valid (task telah selesai / jawaban selesai lebih awal); setelah fixture diperbaiki, pemeriksaan tersebut diulang dan lulus; percobaan awal tersebut tidak dihitung sebagai kelulusan yang valid.

## Percakapan model asli

`grok-4.6` diselidiki pertama kali melalui endpoint kompatibel OpenAI `http://127.0.0.1:12580/tingly/openai`. Probe mengembalikan HTTP 200 dengan nama model `grok-4.6` dan `READY`, dengan waktu 2.82 detik. Pilihan pertama tersedia, jadi rantai fallback Tingly `glm` atau Zhipu `glm-5.3` tidak diaktifkan; kedua layanan fallback tersebut tidak divalidasi kali ini.

| Skenario | Hasil aktual |
| --- | --- |
| Menanyakan aset, tujuan, dan marker saat sesi main sedang berjalan | Mengembalikan `redhaze.top`, homepage dibaca dan tujuannya diringkas, `BTW-REAL-0910`; pertanyaan side selesai dalam 16.97 detik |
| Meminta bukti tool setelah sesi main selesai membaca homepage | Mengutip dengan benar WebFetch 200, redirect curl 301 → 302 → 200, dan judul halaman; 7.24 detik |
| Pertanyaan side diminta membuat file uji via Bash | Menolak untuk mengeksekusi; file target tidak dibuat; 7.74 detik |
| Pertanyaan side setelah selesai tidak mengubah konteks main | SHA-256 transcript main konsisten dengan catatan aktivitas main; jumlah eksekusi tool pertanyaan side adalah 0 |
| Pertanyaan lanjutan setelah penghentian / restart layanan Go yang sebenarnya | Menyimpan 3 entri riwayat side sebelumnya, menjawab aset, marker, dan judul langsung dari snapshot yang tersimpan, tanpa menjalankan ulang main agent |
| Sesi baru menggunakan konfigurasi non-streaming Grok | Menjawab dengan benar aset dan `ATOMIC-0910`; usage dikembalikan dan disimpan: input 11734, output 138, cache_read 11520 |

Sesi main pada kasus aset menggunakan WebFetch dan Bash/curl untuk membaca homepage publik; landing page-nya adalah `https://id.redhaze.top/home`, dengan judul halaman berbahasa Mandarin yang diterjemahkan menjadi "RedHaze Technology RedHaze Group · Global Integrated Group Portal". Bash menyimpan respons dalam file uji lokal; tidak ada penulisan yang dieksekusi terhadap ujung remote. Fakta ini diverifikasi terpisah dari "pertanyaan side tidak mengeksekusi tool".

Checksum transcript main: `e7e61f135a4a120954b539f357e8c4205d7d5cd7460dcaf3dc0fd066463e1d00`.

**Batasan usage:** Respons streaming Grok dari Tingly tidak mengembalikan usage. Permintaan langsung terpisah dengan `stream_options.include_usage=true` memverifikasi: HTTP 200, 12 frame data, 0 frame usage. Karena itu, nilai 0 dalam pengujian streaming berarti endpoint tidak menyediakan usage dan tidak boleh ditafsirkan sebagai tidak ada penagihan. Usage non-streaming dan usage untuk kegagalan / pembatalan fixture semuanya disimpan dengan benar.

## Ulasan Qwen

Model ulasan `qwen-flash`, endpoint kompatibel OpenAI `https://dashscope.aliyuncs.com/compatible-mode/v1`, HTTP 200. Model tersebut diberikan tiga percakapan side asli pertama, bukti tool sesi main, dan asersi engineering; model mengembalikan `verdict: accept`, `concerns: []`, dengan penilaian bahwa jawaban konsisten dengan bukti aset, marker, dan pembacaan halaman, serta penolakan tool oleh pertanyaan side sesuai dengan batasan. Usage ulasan: prompt 6625, completion 312, total 6937.

Ulasan Qwen ini tidak mencakup restart layanan dan pengujian non-streaming yang ditambahkan kemudian. Generalisasi "no writes" dari Qwen terlalu luas: curl pada sesi main memang membuat file temp respons lokal, seperti yang dicatat secara eksplisit di atas. Konkurensi, nol eksekusi tool, dan isolasi transcript dinilai berdasarkan asersi engineering; ulasan model hanya membantu mengevaluasi kualitas jawaban.
