# Scanner User-Agent

Asesmen terotorisasi dapat memilih memakai User-Agent ARTEX yang stabil pada permintaan HTTP target yang didukung. Pusat operasi keamanan (SOC), tim respons insiden (IR), atau tim respons insiden komputer (CIRT) dapat mencari label tersebut di log web application firewall (WAF) dan mengkorelasikan kandidat event dengan catatan asesmen yang disetujui.

## Konfigurasikan tugas

Tambahkan `task_user_agents` ke `config.json` ARTEX yang aktif, sambil mempertahankan konfigurasi lain Anda. Setiap kunci adalah ID tugas yang sudah ada, ditulis sebagai bilangan bulat desimal positif tanpa angka nol di awal. Setiap entri tugas memerlukan daftar `origins` yang tidak kosong berisi origin HTTP atau HTTPS persis yang disetujui. Gunakan scheme dan host, dengan port bila perlu. Cantumkan setiap origin secara eksplisit dan jangan sertakan wildcard, path, query, fragment, dan kredensial. ARTEX mencocokkan URL berdasarkan scheme, host, dan port. Perbedaan kapitalisasi huruf pada host dan port default yang ditulis secara eksplisit diperlakukan sebagai setara.

Hilangkan `reference` atau gunakan string kosong untuk label dasar. Referensi publik boleh berisi 1 sampai 64 huruf ASCII, digit, titik, garis bawah, atau tanda hubung. ARTEX memeriksa pengaturan ini saat startup dan menolak file yang tidak valid. Mulai ulang setelah penyuntingan. Hapus entri tugas untuk menonaktifkan labelnya.

Saat startup, ARTEX mencatat peringatan dan mengabaikan entri yang tugas aktifnya tidak ada di basis data. Entri tersebut tetap nonaktif untuk proses itu bahkan jika tugas kemudian menerima ID tersebut atau dipulihkan. Mulai ulang dengan tugas yang ada di basis data untuk menerapkan entrinya.

Jika konfigurasi Anda mempunyai kunci prarilis `assessment_identification`, pindahkan entrinya ke `task_user_agents` seperti yang ditunjukkan di bawah ini. Setiap entri memerlukan daftar `origins`. Hapus kunci lama sebelum memulai ulang.

```json
{
  "task_user_agents": {
    "123": {
      "origins": ["https://shop.example.test"],
      "reference": "FS-17"
    },
    "456": {
      "origins": ["http://status.example.test:8080"]
    }
  }
}
```

Pada origin yang tercantum, tugas `123` memakai `ARTEX-Assessment/1.0 (engagement=FS-17)` dan tugas `456` memakai `ARTEX-Assessment/1.0`. Gunakan referensi yang dapat digunakan bersama kedua tim dan aman bagi layanan penerima, perantara, dan lognya. Simpan kredensial, data pribadi, dan nomor tiket rahasia di catatan engagement privat. Lihat urutan pencarian file konfigurasi di [panduan operasional](OPS.md#2-configuration-precedence).

## Cakupan fase 1

Fase pertama mencakup permintaan HTTP custom tool ARTEX dengan ID tugas aktif yang cocok dan origin tujuan yang tercantum. Fase ini juga mencakup probe pengayaan HTTP jika dipanggil dengan konteks tugas tersebut untuk origin yang tercantum. Kode produksi saat ini tidak memiliki pemanggil yang mengantrekan probe ini. Permintaan chat dan pengujian editor memakai perilaku User-Agent normalnya.

Daftar origin juga berlaku saat target gate atau noise profile nonaktif. Periksa ruang lingkup yang disetujui dan daftar origin sebelum mengaktifkan label. HTTP custom tool mempertahankan label yang dihasilkan selama rantai redirect tetap pada origin awalnya. Perubahan origin menghilangkan label untuk sisa rantai, bahkan jika origin berikutnya tercantum. Saat diaktifkan, target gate mengevaluasi setiap hop berdasarkan aturan yang sudah ada. Probe pengayaan berhenti pada redirect. Capture dapat membantu memeriksa permintaan di tempat rutenya mendukung.

Pengaturan User-Agent eksplisit yang sudah ada pada HTTP custom tool didahulukan daripada label asesmen, termasuk nilai kosong yang eksplisit. Dengan noise profile aktif, `ARTEX_TARGET_USER_AGENT` yang dikonfigurasi tetap dapat mengisi nilai kosong. Lihat [preseden konfigurasi](OPS.md#2-configuration-precedence).

WebFetch memakai User-Agent milik klien Norma. Shell dan tool eksternal, lalu lintas browser, penyedia model dan pencarian, MCP, dan panggilan manajemen berada di luar fase ini.

### Pemutaran ulang manual

Pemutaran ulang manual dapat mengirim ulang label asesmen yang dipilih operator dari capture bahkan setelah URL diubah. Tinjau tujuan dan header sebelum mengirim dan hapus label bila tidak sesuai untuk tujuan tersebut. Pembuatan label otomatis hanya berlaku pada jalur permintaan tugas di atas. [Perilaku replay](traffic-rewrite-rules.md#replay)

Penerimaan fase 1 memakai penerima HTTP lokal untuk memverifikasi nilai persis di wire untuk setiap klien yang tercakup, dengan noise profile aktif dan nonaktif serta dengan rute langsung dan rute yang direkam bila didukung. Sertakan tugas yang tidak dikonfigurasi, referensi kosong, User-Agent eksplisit, tujuan yang tercantum dan tidak tercantum, redirect, dan permintaan tanpa konteks tugas yang cocok. Periksa bahwa ID tugas yang hilang saat startup tetap nonaktif untuk proses itu, label yang dihasilkan tetap dalam tugas dan origin yang dikonfigurasi, dan pemutaran ulang manual mengirim User-Agent yang dipilih tanpa menghasilkan label asesmen.

## Triase WAF untuk SOC, IR, dan CIRT

1. Sebelum pengujian, catat aset yang disetujui, jendela waktu UTC, aktivitas yang diizinkan, dan referensi publik. Bagikan rincian itu dan kontak eskalasi kepada para defender melalui kanal yang disepakati. Anggap label sebagai bidang opsional dalam catatan asesmen.
2. Saat triase, cari User-Agent persis atau referensi engagement di tempat logger menyimpannya. Periksa timestamp, host, method, path, IP sumber, aksi WAF, ID rule, dan ID request bila tersedia. Pastikan bidang mana yang disimpan dan apakah bidang itu disamarkan di WAF Anda. [Referensi bidang AWS WAF](https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html)
3. Gabungkan kandidat event dengan ruang lingkup yang disetujui dan jendela UTC. Perkuat event individual dengan bukti seperti ID request yang dikeluarkan defender dan catatan run operator yang disetujui. Lanjutkan investigasi standar untuk event dengan bukti hilang atau bertentangan. Biarkan permintaan yang diblokir dan yang mendapat challenge tetap terlihat untuk validasi.

User-Agent adalah metadata yang dinyatakan sendiri. Verifikasi engagement secara independen dan serahkan keputusan otorisasi, autentikasi, penegakan WAF, alert, dan eskalasi kepada kontrol yang sudah ada. Header yang cocok saja tidak dapat menetapkan siapa pengirim permintaan atau membenarkan entri allowlist.

## Pelaporan HackerOne

1. Periksa halaman keamanan program dan ruang lingkup serta persyaratan pengujian aset tertentu. Jika program menetapkan User-Agent persis atau header identifikasi lain, masukkan header wajib itu ke header permintaan HTTP custom tool dan periksa nilai efektifnya. Gunakan label ARTEX yang stabil bila program mengizinkan. [Panduan halaman keamanan HackerOne](https://docs.hackerone.com/en/articles/8490833-security-page)
2. Kirim melalui formulir laporan program dan pilih aset yang terdampak. Sertakan isu dan dampaknya, dan tambahkan nilai identifikasi yang persis, timestamp UTC, ID request yang aman, dan bukti permintaan yang disanitasi bila bermanfaat. Bagikan hanya data yang dibutuhkan program untuk menemukan dan memvalidasi event. [Panduan pengiriman laporan HackerOne](https://docs.hackerone.com/en/articles/8473994-submitting-reports)
3. Gunakan thread laporan untuk pertanyaan korelasi dan ikuti instruksi program untuk retest apa pun. [Panduan pascapengiriman HackerOne](https://docs.hackerone.com/en/articles/15518592-post-submission-guide)

## Latihan log WAF offline

Gunakan baris di bawah ini sebagai latihan tabletop. Baris tersebut mewakili catatan WAF fiktif, dengan alamat TEST-NET yang dicadangkan. Tidak ada permintaan yang dikirim. `assessment` adalah singkatan dari `ARTEX-Assessment/1.0 (engagement=FS-17)`, dan `—` berarti log tidak mempunyai nilai User-Agent untuk event tersebut. [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737.html)

Catatan yang disetujui untuk `FS-17` mencakup `shop.example.test` dari `10:00` inklusif sampai `10:30` eksklusif UTC pada hari latihan yang sama. Catatan run sintetis secara independen menautkan ID request yang dikeluarkan defender, `W01`, `W02`, dan `W03`, ke jendela, host, dan referensi tersebut. Ketiga event itu adalah positif yang diketahui dalam latihan ini.

| Request ID | Waktu UTC | Host | IP sumber | User-Agent | Aksi WAF |
| --- | --- | --- | --- | --- | --- |
| W01 | 10:03 | `shop.example.test` | `192.0.2.10` | assessment | Allow |
| W02 | 10:07 | `shop.example.test` | `198.51.100.24` | assessment | Block |
| W03 | 10:11 | `shop.example.test` | `198.51.100.24` | — | Challenge |
| W04 | 10:14 | `shop.example.test` | `203.0.113.9` | assessment | Block |
| W05 | 10:17 | `status.example.test` | `192.0.2.10` | assessment | Allow |
| W06 | 10:37 | `shop.example.test` | `192.0.2.10` | assessment | Block |
| W07 | 10:18 | `shop.example.test` | `203.0.113.9` | `ExampleClient/1.0` | Allow |

| Filter | ID yang diharapkan | Perbandingan dengan positif yang diketahui |
| --- | --- | --- |
| User-Agent persis saja | W01, W02, W04, W05, W06 | 2 cocok, 3 positif palsu, 1 event terlewat |
| User-Agent, host yang disetujui, dan jendela UTC | W01, W02, W04 | 2 cocok, 1 positif palsu, 1 event terlewat |
| ID request catatan run, host yang disetujui, dan jendela UTC | W01, W02, W03 | 3 cocok, 0 positif palsu, 0 event terlewat dalam fixture ini |

`W04` tetap memerlukan triase normal setelah filter host dan jendela. `W03` dapat dipulihkan melalui ID request dalam catatan run yang disetujui meskipun User-Agent-nya hilang dari log. Gabungan akhir memakai catatan independen yang sudah tersedia dalam latihan. Dalam produksi, ID request yang hilang atau catatan yang tidak lengkap dapat membuat hasil tidak terselesaikan.

### Bandingkan engagement dengan log penerima

Jalankan perbandingan secara lokal dengan Python 3.9 atau lebih baru. Contoh ini memakai tujuh event di atas.

```sh
python3 scripts/assessment_waf_check.py docs/examples/assessment-run.json docs/examples/assessment-waf-events.json
```

1. Penguji menyiapkan [catatan run](examples/assessment-run.json) dari buktinya sendiri. Untuk pertukaran yang direkam, buka **Traffic**, pilih permintaan, dan salin `X-Request-ID` publik yang disepakati dari header responsnya. Sertakan penerima yang menerbitkan ID tersebut (`source`), origin yang disetujui, jendela UTC, dan satu entri per permintaan dengan ID publik, method, dan target permintaan yang persis, termasuk query-nya. Catat retry secara terpisah. Penguji dapat memberikan User-Agent program, nilai miliknya sendiri, atau menghilangkan `expected_user_agent`.
2. Defender menyiapkan [event penerima](examples/assessment-waf-events.json) secara independen dari log penerima tersebut. Gunakan nama sumber yang sama dan pertahankan ID, method, dan target yang persis. Gunakan `null` untuk bidang yang tidak tersedia. Jendela mencakup awalnya dan mengecualikan akhirnya. Log aplikasi, reverse proxy, atau penerima HTTP lokal dapat menyediakan event ini.
3. Tinjau laporan JSON bersama-sama. ID unik dengan sumber, ruang lingkup, waktu, dan aktivitas yang cocok adalah **terkorroborasi**, termasuk block atau challenge. Kecocokan yang hanya berdasarkan UA adalah **kandidat**. ID duplikat, catatan yang hilang, dan rincian yang bertentangan memerlukan investigasi. Kecocokan mengidentifikasi permintaan dalam catatan yang diberikan. Catatan engagement menetapkan otorisasi.

Jika program menetapkan User-Agent persis, tambahkan `--check-required-ua`. Dalam setiap event penerima, berikan `user_agent_values` hanya bila penerima menyimpan **setiap** kemunculan. Misalnya, `["ExampleResearch/1.0"]` mencatat satu nilai, `[]` mencatat ketiadaan, dan dua entri mencatat bidang duplikat. Bidang log yang diratakan dapat mendukung pencarian, tetapi membuat pengiriman yang persis tidak dapat ditentukan. Opsi ini mengevaluasi ekspor secara offline dan tidak berpengaruh pada pengiriman permintaan.

### Kaitkan event penerima ke tugas

Tambahkan `--task-manifest /path/to/manifest.json` untuk setiap arsip tugas format v3 saat ini dari instalasi ARTEX yang sama. Manifest v1/v2 yang lebih lama ditolak untuk atribusi tugas. Tetapkan origin dan integritas arsip sebelum mengekstraknya. Checker memvalidasi bidang kepemilikan internal. Manifest yang disalin, disunting, atau diimpor ulang dapat berisi bidang yang konsisten secara internal, dan checker tidak mengautentikasi file JSON mandiri. Simpan secara lokal karena berisi riwayat tugas privat. Berikan hanya ID request yang telah ditetapkan pemilik penerima sebagai publik. Token dapat tampak seperti ID yang valid. Laporan menyertakan ID publik dan nomor tugas/aktivitas yang cocok, serta menghilangkan output tool mentah, target permintaan, dan User-Agent.

- **HTTP native.** Pilih proxy perekaman bawaan pada HTTP custom tool yang dipakai tugas. Ketika klien menerima `X-Request-ID` yang memenuhi syarat, ARTEX menyimpan aktivitas tugas `native_http_response_id` dengan waktu pengamatan UTC, method, origin, dan digest SHA-256 dari target permintaan dan ID. Panggilan langsung, hasil yang dipakai ulang dari cache ARTEX, ID yang diberikan pemanggil, respons dengan penanda cache yang dikenali, dan redirect yang meninggalkan origin awal tidak menghasilkan tanda terima yang cocok untuk respons tersebut. Retry yang memenuhi syarat dapat memiliki tanda terimanya sendiri. Dalam `native_http_observations`, checker mencocokkan aktivitas terstruktur dengan event penerima yang sudah terkorroborasi, dengan memeriksa jendela waktu, origin, method, dan target permintaan. Pengamatan native yang berulang untuk ID yang sama ditandai ambigu. Lihat log penerima untuk menetapkan hop mana yang menerbitkan ID tersebut.
- **Output tool Bash dan MCP.** `task_output_reports` mencantumkan output tool yang berhasil yang melaporkan ID publik yang sama dengan event yang terkorroborasi. Beberapa tugas dapat melaporkan ID yang sama. Nama tool MCP arsip tidak membedakan stdio dari layanan remote. Ini mengidentifikasi tugas pelapor. Pengirim terverifikasi dari pertukaran proxy bersama tetap tidak diketahui.

Aktivitas native mencatat header respons yang diterima klien. Respons dapat berakhir sebelum ARTEX menerima ID-nya, bahkan bila penerima mencatat permintaan. Pengujian lokal sesekali mengamati hal ini pada respons HTTPS 204 yang dicegat secara bersamaan. Biarkan upaya tersebut tetap belum terselesaikan kecuali catatan independen mengkorroborasinya.

Untuk serah terima, bagikan origin yang disetujui, jendela UTC, UA yang diketahui bila ada, sumber penerima, dan ID publik yang terkorroborasi melalui kanal engagement yang disepakati. Simpan manifest lengkap dan log mentah bersama pemiliknya masing-masing.

## Proposal fase 2 untuk lalu lintas proxy yang dapat diatribusikan

Tinjau ulang rute capture proxy secara terpisah setelah rute tersebut dapat mengikat setiap permintaan shell yang memenuhi syarat ke konteks tugas tepercaya dan memverifikasi tujuan terhadap ruang lingkup yang disetujui tugas itu. Metadata atribusi internal harus tetap di dalam ARTEX. Terapkan label yang stabil satu kali dan tetapkan presedensinya di samping aturan rewrite proxy yang sudah ada.

Sebelum rilis, verifikasi keputusan header dan ruang lingkup di penerima lokal untuk HTTP dan HTTPS yang dicegat. Uji redirect dalam ruang lingkup yang sama dan lintas ruang lingkup, tugas yang bersamaan, lalu lintas tanpa penanda, jalur shell langsung, capture nonaktif, dan replay. Sertakan permintaan bawaan yang sudah berlabel di fase 1 dan verifikasi bahwa proxy tidak menambahkan label kedua maupun metadata tugas pada wire. Dokumentasikan rute yang terverifikasi dan cara operator memeriksa hasilnya.
