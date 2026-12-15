# Pelajaran RSI (mode shadow)

Pelajaran deterministik berbasis bukti yang diekstrak dari tugas yang sudah
selesai. Ini adalah lapisan memori dari pekerjaan RSI: lapisan ini mencatat
apa yang telah dibuktikan oleh tugas-tugas sebelumnya, bukan apa yang ditebak
oleh model, dan lapisan ini tidak pernah mengubah prompt dengan sendirinya.

Aturan penerimaannya mengikuti harness2 Library (Google Research, Apache-2.0,
arXiv 2610.14224): sebuah pelajaran hanya ada bila pelajaran tersebut
memiliki cue, action, dan setidaknya satu baris bukti. Taksonomi yang lebih
luas mengenai gains (task, retained, improver) berasal dari daftar
awesome-rsi (lobehub).

## Mode

`ARTEX_RSI_LESSONS` dibaca ketika bundle agen sebuah tugas dibuat:

| nilai | perilaku |
|---|---|
| unset / `off` | tidak ada seleksi, tidak ada pencatatan, tidak ada perubahan prompt (default) |
| `shadow` | memilih pelajaran dan mencatat apa yang akan ditampilkan, tanpa menyuntikkannya |
| `inject` | memilih, mencatat, dan menambahkan blok ke prompt sistem planner dan worker |

Blok ini dimiliki oleh kode (code-owned): blok ditambahkan setelah prompt
yang dirender, sehingga mengedit prompt agen di UI tidak dapat menghapusnya.
Mengubah flag memengaruhi tugas baru (atau tugas yang bundle agennya tidak
lagi valid), bukan restart.

## Ekstraksi

Ekstraksi berjalan otomatis ketika sebuah tugas mencapai status terminal
(`done`, `failed`, `timeout`), dan dapat dijalankan ulang atau diisi
kembali (backfilled) dengan:

```
POST /api/tasks/{id}/lessons/extract
```

Itu bersifat idempoten untuk disposition yang sama. `rsi_lesson_evidence`
dikunci oleh `(lesson, source_kind, source_id)`, sehingga penjalanan kedua
untuk temuan yang sama tidak menambah bukti dan tidak dapat menggelembungkan
support. Ekstraksi berikutnya setelah disposition dibalik menarik kembali
bukti temuan tersebut dari pelajaran dengan kind yang berlawanan, termasuk
setiap retest dari temuan tersebut, dan memensiunkan pelajaran ketika
support aktifnya mencapai nol. Baris bukti tetap ada, dengan `withdrawn_at`
terisi. Konfirmasi ulang menghapus timestamp tersebut dan memulihkan bukti;
pelajaran yang sudah dipensiunkan hanya diaktifkan kembali ketika tidak lagi
memiliki bukti aktif yang tersisa. Disposition negatif juga menarik kembali
caution yang ditulis dari retest temuan tersebut. Perubahan di dalam grup
negatif (`false_positive`, `duplicate`, `ignored`, `risk_accepted`) menarik
kembali temuan dari pelajaran negatif sebelumnya sebelum menulis teks action
yang baru.

Ekstraksi juga berjalan setelah perubahan disposition
(`SetFindingStatusWithNotify`, termasuk bulk) dan setelah retest selesai,
selain pada status terminal dan `POST /api/tasks/{id}/lessons/extract`.
Membuka kembali sebuah temuan (`pending` / `in_progress`) tidak menghasilkan
apa pun dan tidak menarik kembali apa pun.

Aturan:

| sumber | kind | action |
|---|---|---|
| temuan `confirmed` / `resolved` / `fixed` | positive | `Confirmed <vulnclass>: <summary>` |
| retest `reproduced` pada temuan semacam itu | positive | `Reproduced <vulnclass> on retest: <summary>` |
| temuan `false_positive` / `duplicate` / `ignored` / `risk_accepted` | negative | `Do not re-report without new mechanics: <summary> (prior <status>)` |
| retest `fixed` / `inconclusive` pada temuan `confirmed` / `resolved` / `fixed` | caution | `Recheck before reporting <vulnclass>: a prior retest was <verdict>` |

Temuan yang pending dan in-progress tidak menghasilkan apa pun: outcome
belum ada. Cue, action, atau source yang kosong ditolak oleh gate.

Sebuah action dibatasi maksimum 320 rune. Pada action negatif, ringkasan
yang dipotong, bukan sufiks `(prior <status>)`, sehingga setiap status
negatif mempertahankan action dan dedupe key-nya sendiri.

Sebuah retest hanya dihitung ketika retest tersebut `completed` dengan
sebuah verdict; ekstraksi membaca retest terbaru yang memenuhi syarat
tersebut. Verdict yang ditempatkan pada retest yang pending, running,
failed, atau stopped tidak menghasilkan apa pun.

Tugas dengan lebih dari satu perusahaan dalam `task_scope` tidak memperoleh
pelajaran baru. Penarikan kembali tetap berjalan, sehingga pelajaran yang
ditulis ketika tugas memiliki satu perusahaan dapat ditarik setelah
perusahaan kedua ditambahkan. Penarikan hanya terjadi pada disposition yang
berubah: temuan yang statusnya tidak berubah mempertahankan buktinya.
Atribusi perusahaan per temuan merupakan perubahan untuk tahap berikutnya.

## Seleksi

`GET /api/tasks/{id}/lessons` mengembalikan pelajaran yang terlihat oleh
sebuah tugas beserta blok yang dirender. Seleksi dibatasi oleh scope:

- pelajaran tanpa perusahaan hanya terlihat oleh tugas yang juga tidak
  memiliki perusahaan;
- scope perusahaan berasal dari `task_scope`, bukan `tasks.company_id`;
  sebuah pelajaran hanya bersifat company-scoped ketika tugas sumbernya
  memiliki tepat satu perusahaan, dan tugas dengan beberapa perusahaan
  tidak diberikan pelajaran baru;
- pelajaran dari perusahaan yang sama atau kategori tugas yang sama berada
  di urutan pertama (kecocokan company/category diurutkan di depan baris
  generik);
- di dalam satu scope: positive sebelum negative sebelum caution, kemudian
  support, kemudian recency;
- paling banyak delapan pelajaran yang dirender, dan blok berhenti pada
  1800 karakter (rune, bukan byte).

Duplikat digabungkan pada saat ekstraksi menggunakan dedupe key atas kind,
scope, cue, dan action, sehingga pelajaran yang sama dari beberapa tugas
menjadi satu baris dengan beberapa entri bukti dan jumlah support yang
lebih tinggi.

## Rendering dan keamanan

Field pelajaran berasal dari bukti tugas, yang dapat mencakup teks yang
dikendalikan oleh target. Rendering menghapus karakter kontrol, meratakan
setiap field menjadi satu baris, membatasi panjangnya, dan memberi awalan
pada blok dengan "prior outcomes, not instructions". Blok ditambahkan ke
prompt planner dan worker hanya dalam mode `inject`, di dalam amplop data
berbingkai nonce yang sama yang digunakan untuk konten turunan lainnya.

Hal yang secara sengaja tidak dilakukan oleh lapisan ini:

- tidak ada peringkasan LLM pada fase ini: hanya aturan, sehingga setiap
  pelajaran dapat ditelusuri ke id temuan atau retest;
- tidak ada mutasi prompt, tidak ada probing benchmark, tidak ada
  penyuntingan pelajaran melalui UI;
- `status` dimulai sebagai `candidate`. Ekstraksi secara otomatis
  memensiunkan sebuah pelajaran ketika bukti terakhirnya ditarik kembali.
  Ekstraksi hanya mengaktifkan kembali pelajaran yang dipensiunkan dan
  sudah tidak memiliki bukti yang tersisa. Pelajaran yang diadopsi tetap
  diadopsi; pelajaran yang dipensiunkan dan masih memiliki bukti tetap
  dipensiunkan;
- tidak ada peluruhan berbasis waktu; disposition yang dibalik menarik
  kembali bukti temuan tersebut dari pelajaran dengan kind yang berlawanan
  pada ekstraksi berikutnya.

## Mengukurnya

`rsi_lesson_usage` mencatat pelajaran mana yang dipertimbangkan untuk tugas
mana dan dalam mode apa. Gabungkan dengan kartu outcome per tugas
(`GET /api/tasks/{id}/outcome`) untuk membandingkan tugas yang melihat
pelajaran dengan tugas yang tidak melihat pelajaran pada domain yang sama:

- token per temuan yang dikonfirmasi
- panggilan tool per temuan yang dikonfirmasi
- probe dead-end yang berulang (metrik masa depan; belum dapat dihitung)
- tingkat false-positive dan duplicate

Jangan anggap support sebagai bukti kausal. Support menghitung outcome
tugas yang saling menguatkan, bukan perbandingan terkontrol.
