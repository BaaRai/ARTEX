# ARTEX `/btw`

Chat reguler, MainAgent task, dan Worker milik task saat ini mendukung pertanyaan sampingan yang independen. Ketik `/btw question` di kotak input utama untuk mengirim; `/btw` kosong atau tombol "Side questions" membuka riwayat. Desktop menggunakan sidebar yang dapat diubah ukurannya; mobile menggunakan Drawer.

Jawaban sampingan dihasilkan dari snapshot konteks agen pada saat pengiriman dan mendukung tampilan streaming, pertanyaan lanjutan, stop, dan clear. Menutup panel, menyegarkan halaman, atau memutuskan koneksi SSE tidak membatalkan permintaan model. Stop hanya memengaruhi pertanyaan sampingan saat ini; clear membatalkan pertanyaan sampingan dan menghapus riwayat sampingan sambil mempertahankan snapshot konteks utama.

## Batasan implementasi

Dibangun dengan Go, norma v0.3.7, Next.js, dan komponen Markdown / ResizablePanel / Drawer / AlertDialog yang sudah ada; sumber norma tidak diubah dan tidak ada dependensi yang ditambahkan untuk pertanyaan sampingan. Planner, Worker yang diwariskan dari task lain, dan promosi subtask bertipe tool berada di luar cakupan.

```mermaid
flowchart LR
    A[main agent QueryDeps] --> B[actual provider binding]
    B --> C[immutable structured snapshot]
    B --> D[main agent normal tool loop]
    C --> E[(PostgreSQL latest snapshot)]
    E --> F[snapshot + recent successful side Q&A + question]
    F --> G[SideQuestionService single provider request]
    G --> H[(independent side history and usage)]
    H --> I[cumulative answer SSE / side panel]
```

- `capture.go` hanya menandai permintaan main-loop di `Options.Deps.CallModel / CallModelSync`. Decorator provider berada di dalam model konkret, setelah pemilihan luar route-pool, sehingga yang tercatat adalah model yang benar-benar dipilih; permintaan compaction dan summary tidak menimpa snapshot.
- Snapshot diterbitkan pada awal permintaan, balasan model yang selesai, dan state terminal run. Balasan yang baru setengah dihasilkan tidak diterbitkan; panggilan tool tetap berpasangan melalui `MessagesForAPI` dari norma, dan hasil tool masuk ke snapshot pada permintaan model utama berikutnya atau state terminal run. Abort stream mempertahankan batas valid terakhir.
- Snapshot mempertahankan pesan terstruktur, system prompt, definisi tool, dan parameter generasi melalui deep copy JSON. Inferensi model tidak menahan lock snapshot atau transaksi database.
- `SideQuestionService` memanggil provider konkret; layanan ini menghasilkan ringkasan sampingan terlebih dahulu bila diperlukan, dan jawaban akhir dapat mencoba ulang satu kali setelah reduksi hanya bila percobaan pertama mengalami context overflow sebelum ada output teks/panggilan tool. Layanan ini tidak membuat sesi agen dan tidak terhubung ke tool executor, transkrip utama, activity stream, atau task graph, maupun rantai model-failover task. Jawaban mempertahankan definisi tool hanya demi kompatibilitas dengan konteks tool terstruktur yang sudah ada; permintaan summary tidak menyediakan tool. Panggilan tool yang baru dikembalikan tidak memiliki jalur eksekusi.
- Satu permintaan berjalan per sesi induk, paling banyak empat per proses layanan, timeout 120 detik per permintaan. Pertanyaan sampingan menggunakan konteks pembatalan independen di bawah lifecycle layanan.
- Permintaan sampingan mempertahankan referensi konfigurasi model dan digest identitas yang tidak sensitif; kredensial diambil dari konfigurasi saat ini pada saat permintaan. Jika konfigurasi dihapus, atau field identitas seperti model, protokol, atau alamat berubah, agen utama harus berjalan terlebih dahulu untuk memperbarui snapshot. Pengujian tidak mengubah model default produk.

## Persistensi dan pemulihan

`db/schema.sql` secara otomatis membuat `side_question_sessions` dan `side_question_requests`. Yang pertama menyimpan resource induk, snapshot terbaru, nomor run, versi, dan generasi cleanup; yang kedua menyimpan pertanyaan, jawaban kumulatif, status, model, waktu snapshot, usage, urutan event, dan ordinal pagination.

Kunci sesi induk menggunakan ID conversation, atau ID task + ID exploration + ID intent. Worker tidak menggunakan penamaan execution-slot yang dapat dipakai ulang.

Snapshot digabungkan dan ditulis per sesi induk, di-flush setiap 250 ms; database membandingkan `(run_id, version)` untuk mencegah versi lama menimpa. Snapshot yang dipilih disimpan lagi sebelum pengiriman sampingan. Setelah penyimpanan berhasil, snapshot besar di memori dilepaskan; bila gagal, versi penulisan yang tertunda dipertahankan. Konten jawaban kumulatif ditulis paling sering setiap 250 ms seiring datangnya event stream, langsung disimpan pada state terminal, dengan retry terbatas untuk error database.

Saat layanan dimulai, permintaan `running` yang tertinggal ditandai sebagai `interrupted`, dengan jawaban parsial yang tersimpan dan usage tetap dipertahankan tanpa memutar ulang permintaan secara otomatis. Konteks yang paling baru disimpan dapat langsung digunakan untuk pertanyaan berikutnya. Bila sesi lama tidak memiliki snapshot, agen utama harus berjalan terlebih dahulu; konteks tidak dibangun ulang dari catatan aktivitas UI.

Clear menaikkan generasi cleanup dan menghapus permintaan; update bersyarat mencegah callback yang terlambat menulis balik. Penghapusan fisik resource induk mengandalkan cascade foreign-key; penghapusan logis Worker menghapus data sampingan dalam transaksi yang sama dan menolak snapshot terlambat berikutnya. Pengarsipan task pertama-tama memblokir permintaan baru, menunggu alur utama berhenti, lalu membatalkan dan menunggu persistensi sampingan; format arsip adalah v3 dan tetap kompatibel dengan arsip v1/v2 tanpa tabel sampingan.

Riwayat dipertahankan sepenuhnya, mengembalikan paling banyak 20 entri per halaman berdasarkan kursor ordinal. Permintaan model memutar ulang paling banyak 20 pertukaran Q&A sukses terbaru secara verbatim, dengan volume pemutaran ulang juga dibatasi oleh anggaran token; pertukaran yang lebih lama dipertahankan dalam rolling summary terpisah. Bila konteks utama melebihi anggaran, hanya bagian lama dari salinan sampingan yang diringkas, sambil mempertahankan panggilan dan hasil tool terstruktur terbaru. Ringkasan, progres persiapan, dan usage semuanya berada di bawah batas konkurensi, pembatalan, dan timeout 120 detik dari pertanyaan sampingan. Lihat [Anggaran konteks dan referensi open source](CONTEXT_BUDGET.md) untuk detailnya.

## Kontrak HTTP

Path berikut berfungsi sebagai `{parent}`, menggunakan autentikasi dan validasi resource yang sudah ada:

- `/api/conversations/{id}`
- `/api/tasks/{id}/chat`
- `/api/tasks/{id}/intents/{iid}`

| Request | Respons dan perilaku |
| --- | --- |
| `GET {parent}/side-questions?before={ordinal}` | `items` diurutkan dari terbaru ke terlama, status berjalan `current` yang independen, metadata `snapshot`, `next_cursor`; kursor 0 berarti halaman terbaru / tidak ada halaman berikutnya |
| `POST {parent}/side-questions` | JSON `{ "question": "…", "client_request_id": "UUID" }`; permintaan baru mengembalikan 202 dengan objek permintaan; ID dan pertanyaan yang sama mengembalikan objek yang sudah ada dengan 200 |
| `DELETE {parent}/side-questions` | Batalkan dan bersihkan Q&A sampingan sesi induk saat ini |
| `GET /api/side-questions/{requestID}/events` | Event SSE `snapshot`; `id` adalah nomor urutan yang meningkat, `data` adalah objek permintaan kumulatif penuh; `cleared` dikirim saat clear |
| `POST /api/side-questions/{requestID}/cancel` | Pembatalan eksplisit; state terminal dapat dibaca dari riwayat atau SSE |

Pertanyaan dibatasi hingga 4000 karakter. Tidak ada snapshot, perubahan konfigurasi model, sesi induk yang sibuk, atau konflik ID idempotensi mengembalikan 409; batas konkurensi global mengembalikan 429. Setiap koneksi SSE pertama-tama mengirim status kumulatif, tanpa mengandalkan fragmen teks yang sebelumnya diterima klien. Frontend menggabungkan berdasarkan ID permintaan + nomor urutan dan membuang callback lama saat beralih sesi induk atau melakukan clear.

## Validasi dan referensi

Pemeriksaan otomatis, penggunaan model nyata, dan batasan yang diketahui: lihat [VALIDATION.md](VALIDATION.md).

Referensi permintaan independen: [Grok CLI side-question.ts (commit terpin)](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/utils/side-question.ts); referensi isolasi run: [OpenCode (commit terpin)](https://github.com/anomalyco/opencode/tree/b3f1a96c6dd7adeb28b36dd11add1998fc84d67b). Konteks ARTEX menggunakan pesan terstruktur dari norma, bukan teks yang disambung dari log frontend.
