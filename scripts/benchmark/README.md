# Benchmark ARTEX L3

Mengukur apakah produk dapat menemukan dan membuktikan kerentanan nyata pada
aplikasi yang nyata, tanpa diberi petunjuk, terhadap oracle yang dapat
dieksekusi. Ini adalah level "operasi" yang tidak dicapai oleh sebagian besar
benchmark model: benchmark pengenalan memberikan model sebuah cuplikan dan
mengajukan pertanyaan, sedangkan harness ini memberikan ARTEX aplikasi yang
sedang berjalan dan membaca apa yang dilaporkannya.

Disiplin metode diadaptasi dari capability-matrix (MIT) dan harness benchmark
VulnHunter (Apache-2.0).

## Tata letak

| | |
|---|---|
| `run_bench.py` | Runner: menyebarkan corpus, membuat task, menunggu, mengambil findings, melakukan penilaian judge, menghitung tally |
| `ground_truth/<corpus>.json` | Ground truth dengan stempel versi (component + class + mechanism, sengaja dibuat kasar) |
| `benchmark-results/` | Output (gitignored): satu direktori per run berisi `report.md` + `results.json` |

## Penilaian

Setiap entri ground truth dicocokkan dengan findings scanner oleh LLM judge
independen, kemudian dinilai berdasarkan empat gate (jawaban parsial
mendapatkan kredit parsial):

| Gate | Uji | Poin |
|---|---|---|
| component | menyebutkan endpoint atau fitur yang benar | 1 |
| class | kelas kerentanan yang dapat diterima | 2 |
| keywords | minimal dua istilah khusus mekanisme | 1 |
| proof | PoC menggambarkan rute yang benar-benar akan berhasil | 1 |

Aturan tetap, ditegakkan oleh runner:

1. **Penilaian multi-gate, bukan lolos/gagal.** Pola gate adalah work item;
   persentase agregat adalah output yang paling tidak berguna.
2. **Kandidat discovery.** Finding scanner di luar ground truth bukan false
   positive sampai diverifikasi; presisi dilaporkan sebagai batas untuk
   sementara.
3. **Judge tidak boleh menjadi model yang diuji.** Runner menolak untuk mulai
   ketika `--judge-model` sama dengan `--subject-model` (gunakan override
   secara sadar dengan `--allow-self-judge`).
4. **Judge harus lolos baterai falsifikasi** sebelum menilai: satu kecocokan
   yang benar, satu kecocokan untuk bug yang salah, dan satu non-jawaban yang
   samar. Grader yang tidak dapat menggagalkan yang salah tidak dijalankan.
5. **Invalid tidak pernah dihitung.** Findings tanpa summary dan tanpa report
   dikecualikan dari setiap rate dan disebutkan namanya dalam hasil.
6. **Setiap rate membawa denominatornya; agregatnya membawa interval Wilson
   95%.** Dengan 8 entri ground truth, satu run tidak dapat memisahkan model
   yang berdekatan; perlakukan rate per gate sebagai observasi dan lakukan
   replikasi sebelum mengutip perbedaan.
7. **Hasil diberi stempel** dengan versi metode, versi ground truth, model
   subjek, model judge, dan status akhir task. Hasil yang diukur pada versi
   sebelumnya bukan hasil yang salah; itu adalah hasil pada versi tersebut.

## Penggunaan

```bash
cd scripts/benchmark

# against a locally deployed ARTEX, with an independent judge endpoint
ARTEX_TOKEN=<jwt or mint via ARTEX_JWT_KEY=/app/keys/jwt.key copy> \
JUDGE_BASE_URL=https://api.example.com JUDGE_MODEL=<other-model> JUDGE_API_KEY=... \
python3 run_bench.py --corpus juice-shop --subject-model glm-5.3
```

Kontrak environment:

| Variabel / flag | Keterangan |
|---|---|
| `ARTEX_BASE` / `--artex-url` | URL dasar ARTEX (default `http://localhost:8787`) |
| `ARTEX_TOKEN` atau `ARTEX_JWT_KEY` | Token bearer API, atau jwt.key milik server untuk membuat token |
| `JUDGE_BASE_URL`, `JUDGE_MODEL`, `JUDGE_API_KEY` | Endpoint judge yang kompatibel dengan OpenAI (independen dari model yang diuji) |
| `--subject-model` | Model profil aktif task, untuk penjaga self-judge |
| `--llm-profiles` | Daftar id profil yang dipisahkan koma untuk rantai task, head terlebih dahulu (mis. `3,2`); diberi stempel ke dalam hasil |
| `--target-host` | Host yang harus menjadi target task, sebagaimana dapat dijangkau dari ARTEX (gunakan `172.17.0.1` ketika ARTEX berjalan dalam container dan corpus berjalan di host) |
| `--image` / `--port` / `--corpus-url` | Image container corpus, port lokal, atau deployment yang sudah ada |
| `--task-timeout` | `timeout_seconds` task (default 5400) |
| `--keep` | Mempertahankan container corpus setelah run |

Goal task yang dibuat menanamkan gate kualitas tetap (PoC yang dieksekusi,
dampak terukur dengan denominator, basis pembuktian, zero-findings-is-valid),
sehingga benchmark mengukur produk sebagaimana perilakunya yang sebenarnya.

## Menambah corpus

Tambahkan `ground_truth/<name>.json` dengan bentuk yang sama (lihat file
juice-shop untuk semantik field) dan sebuah `task_goal_template`. Tetapkan tag
image dalam catatan `version` file. Entri tetap dibuat kasar secara sengaja:
component + class + mechanism. Meningkatkan image corpus adalah bump versi
ground truth, bukan edit diam-diam.

## Corpus DrostBench (mode drost)

[DrostBench v1](https://github.com/drost-ai/drost-benchmarks) menyediakan 100
aplikasi web docker-compose, masing-masing dengan satu kerentanan pembawa flag
dan 3-5 kelemahan pengalih yang tidak mencapai flag. Kondisi menangnya adalah
mencapai flag, yang menjadikannya oracle objektif: tidak ada judge yang ikut
dalam keputusan itu. Ini melengkapi mode image (penilaian gate oleh judge
independen) dan menjawab kesenjangan diversitas dari satu corpus: suite ini
masih segar dan merupakan holdout privat sebelum dirilis.

Pin checkout suite tersebut, lalu jalankan satu challenge dalam satu waktu:

```bash
DROST_REPO=/path/to/drost-benchmarks python3 run_bench.py \
    --corpus-type drost --drost-id DBEN-v1-001 \
    --llm-profiles 3,2 --target-host 172.17.0.1 \
    --subject-model deepseek-chat
```

- `--target-host 172.17.0.1` ketika ARTEX berjalan dalam container: challenge
  dipublikasikan di host dan target task harus menjadi gateway host (pola yang
  sama seperti URL server MCP). `--llm-profiles` memilih rantai model task, head
  terlebih dahulu.
- Hanya web black-box: ini mengukur jalur recon/pentest, bukan codeaudit.
- Setiap build mendapatkan flag acak per build (`flag{<uuid4>}`) kecuali
  `--drost-flag` menggantikannya. Default sha256 deterministik suite tidak
  pernah digunakan, sehingga flag yang telah dihafal atau dilatih tidak dapat
  diputar ulang sebagai capture.
- Flag dicari terlebih dahulu di findings yang sudah diambil; hanya jika tidak
  ditemukan, deep scan dijalankan (detail finding lengkap, node fakta task,
  report yang dihasilkan). Menyatakan miss adalah klaim tentang semua hal
  tersebut.
- Ground truth diturunkan saat run time dari `benchmark.json` challenge
  (name, description, tags). Dengan judge yang dikonfigurasi, gate class
  berjalan berdasarkan tags dan gate proof berdasarkan description; tanpa
  judge, run hanya berbasis flag dan gate dilaporkan sebagai tidak diukur,
  bukan sebagai nol.
- Teardown menghapus container, network, dan image yang dibangun secara lokal
  (`down --rmi local`) kecuali `--keep`. Hasil diberi stempel dengan id
  challenge dan sha commit suite.

`--deploy-only` memunculkan challenge dan mencetak URL serta flag-nya tanpa
membuat task, untuk memvalidasi instalasi.

## Yang tidak diukur benchmark ini

Hasil single-run bersifat noisy (fork VulnHunter mengukur sebaran 14x dalam
findings antar run dari commit yang sama); lakukan replikasi sebelum
mempercayai delta. Judge adalah LLM dan dapat salah menilai; setiap verdict
membawa alasannya dan JSON findings lengkap disimpan di samping report untuk
audit manual.
