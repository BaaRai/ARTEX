# Navigasi browser

Navigasi halaman direpresentasikan dalam parameter query. Tindakan pengguna
menambahkan entri riwayat; pemulihan preferensi tersimpan awal menggantikan
entri saat ini. Render, polling, dan penanganan back/forward tidak pernah
menyalin state komponen yang sudah usang ke URL. API history bawaan
terintegrasi dengan router Next dan mempertahankan parameter query lain
serta hash. Snapshot server yang stabil mendukung ekspor statis.

| Tampilan | Parameter query |
| --- | --- |
| Detail tugas, detail temuan, arsip tugas, aset, model, aturan, alat, notifikasi | `tab` |
| Pengelompokan temuan | `view` |
| Percakapan, termasuk draf kosong eksplisit | `c` |
| Direktori workspace | `path` |
| Inspektor traffic / eksekusi alat / record LLM | `exchange` / `command` / `record` |
| Kembali dari temuan yang dibuka di dalam tugas | `from_task` |

`context_task` mempertahankan makna semula untuk akses temuan yang
diwariskan. Parameter pengembalian baru ini tidak mengubah data temuan mana
yang disediakan API.

Payload inspector tetap berada di memori (maksimal 100 baris yang sudah
dikunjungi). Back/forward dapat memulihkan baris yang sudah dikunjungi
lintas navigasi klien; setelah muat ulang penuh, record yang dipilih harus
berada dalam daftar yang dimuat. Payload tersebut bukan API permalink
untuk record sembarang. Payload, kredensial, dan isi formulir tidak
ditulis ke URL atau penyimpanan browser. Dialog pembuatan/edit dan filter
tetap menjadi state formulir biasa.

## Pemeriksaan regresi

Jalankan `npm run test:navigation` di `web/` untuk logika history. Tes ini
termasuk dalam CI dan skrip verifikasi repositori.

Untuk pemeriksaan browser, gunakan lingkungan Python dengan Playwright dan
browser Chromium terpasang, lalu mulai frontend mock:

```sh
cd web
NEXT_PUBLIC_MOCK=1 npm run dev -- --hostname 127.0.0.1 --port 18791
```

Di terminal lain:

```sh
ARTEX_TEST_URL=http://127.0.0.1:18791 python3 web/scripts/navigation-browser.py
```

Skrip browser menggunakan fixture demo yang sudah ada, mengeluarkan hasil
JSON dan tangkapan layar di samping skrip, dan berakhir dengan status gagal
jika sebuah kasus gagal. Skrip ini mencakup back, forward, refresh,
pemilihan tab berulang, tab tidak valid, tugas → temuan → pengembalian
kontekstual, pemilihan/draf chat, inspektor record, dan direktori
workspace. `ARTEX_TEST_FILTER` memilih kasus yang namanya mengandung teks
yang diberikan. Gunakan skrip ini terhadap frontend mock, bukan dataset
produksi.
