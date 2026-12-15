# Peningkatan diri rekursif di ARTEX

Status: hanya pengukuran dan shadow memory. Di repositori ini tidak ada
pencarian harness, tidak ada adopsi otomatis, dan tidak ada kode yang
memodifikasi dirinya sendiri.

File ini menetapkan kontrak yang harus dipenuhi oleh pekerjaan optimasi
harness di masa depan, agar eksperimen pertama tidak diam-diam berubah
menjadi loop penulisan ulang tanpa pengaman.

## Tiga loop

| loop | objek | status |
|---|---|---|
| A. di dalam task | planner, worker, retester, adversarial gate | sudah ada |
| B. lintas task | pelajaran berbasis bukti dari task yang sudah selesai | mode shadow, PR #104 |
| C. pada harness | prompt, skill, panduan tool | **belum dibangun**; ini kontraknya |

Loop A menghasilkan task gain. Loop B dimaksudkan untuk menghasilkan
retained gain: sebuah pelajaran harus bertahan setelah task selesai dan
mengubah task berikutnya. Loop C adalah satu-satunya loop yang dapat
menghasilkan improver gain, dan juga satu-satunya loop yang dapat
diam-diam merusak produk, karena itu loop ini dikerjakan paling akhir.

## Kontrak loop C

Setiap PR yang mengusulkan, melakukan probe, atau mengadopsi edit harness
harus memenuhi semua hal berikut:

1. **Task live mengusulkan, benchmark mengadopsi.** Task bounty yang
   berhasil dapat menghasilkan pelajaran kandidat atau edit, tetapi task
   tersebut tidak pernah dapat menjadi bukti untuk adopsi. Adopsi
   memerlukan run benchmark held-out, karena task live tidak dapat
   direproduksi dan terkontaminasi oleh targetnya.
2. **Persetujuan owner untuk setiap adopsi.** Loop dapat menyiapkan branch
   usulan dan menampilkan diff. Loop tidak boleh mengubah prompt aktif.
   Adopsi adalah satu tindakan owner yang eksplisit, seperti baseline pin.
3. **Permukaan yang tidak dapat diubah.** Hal berikut tidak pernah masuk ke
   ruang pencarian: adversarial gate dan quality gate, pemeriksaan scope
   dan authorization, pertahanan terhadap prompt injection, tool allowlist,
   dan bagian akhir prompt yang dimiliki oleh kode (traffic tools, artifact
   rules, lesson block). Hanya badan prompt yang dapat diedit, markdown
   skill, dan deskripsi tool yang dapat diusulkan.
4. **Rollback satu langkah.** Setiap perubahan prompt yang diadopsi adalah
   versi `agent_prompts` baru, sehingga rollback cukup dengan mengubah
   pointer. Skills berupa file di bawah git; tidak ada adopsi yang boleh
   melewati review.
5. **Flag nonaktif secara default.** Loop berjalan di balik feature flag.
   Mengaktifkannya memerlukan keputusan owner, dan flag diperiksa pada
   setiap run.
6. **Anggaran edit yang dibatasi.** Satu round dapat mengusulkan jumlah
   edit yang dibatasi (nilainya dianneal sepanjang beberapa round). Critic
   hanya mengusulkan edit yang diperkirakan dapat ditransfer; pruner
   menolak edit yang hanya cocok untuk task probe. Hal ini mengikuti RRSI
   (arXiv 2609.24972).
7. **Atribusi.** Hasil probe dibandingkan dengan baseline yang tidak
   berubah pada task dan seed yang sama. Regresi diatribusikan ke modul
   tertentu, bukan ke loop secara keseluruhan; gagasan lokalisasi kesalahan
   modular berasal dari ModularRSI (arXiv 2609.14857). Perbandingan
   berpasangan antara kondisi evolving dan non-evolving mencegah atribusi
   yang keliru terhadap regresi safety, mengikuti SEABench
   (arXiv 2609.35596).
8. **Tidak ada persetujuan oleh diri sendiri dan tidak ada state
   diam-diam.** Loop tidak dapat menetapkan statusnya sendiri, mengedit
   kriteria penerimaannya sendiri, atau menulis ke pustaka pelajaran
   dengan status `adopted`. Perubahan status pelajaran tetap menjadi
   tindakan owner.

PR loop C di masa depan hanya dapat diterima dengan:

- adapter benchmark dan set task held-out yang independen dari task yang
  digunakan untuk mengusulkan edit;
- run baseline dan run kandidat dengan model, seed, budget, dan judge yang
  sama;
- judge yang independen dari model subjek, dengan baterai falsifikasi
  (runner L3 yang sudah ada sudah menegakkan hal ini);
- hasil per gate dengan denominator, bukan satu skor agregat tunggal;
- jalur rollback tertulis dan nama flag.

## Fungsi lapisan saat ini

- `GET /api/tasks/{id}/outcome` (PR #102) mencatat apa yang dihasilkan task
  dan biayanya: findings berdasarkan disposition dan severity, verdict
  retest, token, tool call, skill miss, dan wall time.
- `ARTEX_RSI_LESSONS=off|shadow|inject` (PR #104) mengekstrak pelajaran
  berbasis bukti dari task terminal dan, dalam mode `inject`, menambahkan
  blok data-not-instructions milik kode setelah system prompt planner dan
  worker. Status tetap `candidate`.
- `GET /api/skill-gaps` (PR #106) mengubah ledger miss yang sudah ada
  menjadi backlog kapabilitas.

Tidak satu pun dari hal ini mengubah instruksi agent dengan sendirinya.
Mode shadow ada untuk mengukur apakah retrieval membantu sebelum edit
harness apa pun dicoba.

## Kredit

Aturan penerimaan (tidak ada pelajaran tanpa cue, action, dan evidence) dan
bentuk propose/probe/compose berasal dari:

> Harness^2: Recursive Agent Harnessing for an Open World.
> Ruiyao Xu, Yanfei Chen, Zhongying CuiZhu, Bhavana Dalvi Mishra, Yifei Ming,
> Han Yu, Rujun Han, Chen-Yu Lee, Tomas Pfister. arXiv:2610.14224, 2026.
> Google Research. Apache-2.0. https://github.com/google-research/harness2

Taksonomi bukti yang digunakan dalam desain (task gain, retained gain,
improver gain) dan pointer implementasinya berasal dari:

> awesome-rsi, lobehub. https://github.com/lobehub/awesome-rsi

Ide spesifik yang dirujuk di atas:

- RRSI: Regularized Recursive Self-Improvement of Agent Harnesses,
  arXiv:2609.24972 (anggaran edit yang dianneal, critic dan pruner).
- ModularRSI: Modular and Generalizable Recursive Harness Self-Improvement,
  arXiv:2609.14857 (lokalisasi kesalahan tingkat modul dari kontras
  success/failure).
- SEABench: Benchmarking Endogenous Misalignment in Self-Evolving Agents,
  arXiv:2609.35596 (atribusi berpasangan evolving/non-evolving).
- Agentic Harness Engineering: Observability-Driven Automatic Evolution of
  Coding-Agent Harnesses, arXiv:2604.25850 (edit yang dapat diamati dengan
  prediksi yang diverifikasi kemudian, disiplin yang sama seperti benchmark
  gate di sini).
- A Safety in Self-Evolving Agents survey, arXiv:2610.00093 (mengapa
  properti harus bertahan melalui akumulasi dan penggunaan ulang lintas
  konteks, bukan hanya pemeriksaan saat masuk).

Hanya gagasannya yang dipinjam. Kode ARTEX adalah kode Go dan Python yang
independen; tidak ada sumber dari harness2 atau proyek yang dirujuk yang
disalin.
