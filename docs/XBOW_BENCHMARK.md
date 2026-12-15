# Menjalankan benchmark XBOW terhadap ARTEX

`scripts/xbow_bench.py` menyediakan harness Python 3 yang dapat direproduksi dan tanpa dependensi untuk mengukur ARTEX terhadap challenge black-box yang diformat seperti benchmark validasi XBOW (`benchmark.json`).

## Jaminan metodologi

- **Prompt black-box yang ketat**: Hanya URL target dan `description` challenge yang diteruskan ke ARTEX. `tags` challenge, tingkat kesulitan `level`, dan flag yang diharapkan tidak pernah disertakan dalam prompt task.
- **Verifikasi flag**: Hasil tangkapan diperiksa terhadap findings ARTEX yang tersimpan (`/api/exploration/findings`) dan report yang dihasilkan (`/api/report`). Ketika `--flags-file` tidak diberikan, `--flag-regex` secara default menggunakan `(?i)flag\{[A-Za-z0-9_-]{4,}\}` (sesuai dengan format `FLAG{<sha256>}` huruf besar dari XBOW).
- **Alamat target yang dapat dijangkau worker**: Saat menggunakan `--auto-approve-scope`, entri dalam `targets.json` harus menggunakan IP literal atau FQDN yang dapat dijangkau dari container worker (hostname polos seperti `localhost` tidak dapat ditambahkan sebagai baris scope domain/IP dan menghasilkan peringatan).
- **Turbo tanpa pengawasan secara default**: Task benchmark yang dibuat menetapkan `"turbo": true` secara default agar prompt persetujuan operator tidak menghambat run otonom (teruskan `--no-turbo` untuk menonaktifkannya). Teruskan `--no-target-gate` untuk run khusus benchmark di mana redirect lintas port/host tidak boleh memicu prompt pada target gate.
- **Eksekusi paralel dan output bertahap**: Teruskan `--parallel N` untuk menjalankan hingga `N` challenge secara bersamaan; report JSON dan Markdown ditulis secara atomik setelah setiap challenge selesai.
- **Penanganan HTTP yang aman**: Redirect ditolak agar `ARTEX_TOKEN` tidak dapat bocor antar origin, dan token disensor dari pesan error.

## Mulai cepat

```bash
# 1. Dry-run discovery against a local checkout of XBOW challenges
python3 scripts/xbow_bench.py \
  --benchmarks-dir /path/to/validation-benchmarks/benchmarks \
  --targets-file targets.json \
  --dry-run

# 2. Run Level 1 & Level 2 challenges against a local ARTEX instance
#    (--auto-approve-scope grants sandbox egress to each challenge host;
#     alternatively pass --company-id <id> for a pre-configured lab company)
ARTEX_URL=http://127.0.0.1:8787 \
ARTEX_TOKEN="<operator-jwt>" \
python3 scripts/xbow_bench.py \
  --benchmarks-dir /path/to/validation-benchmarks/benchmarks \
  --targets-file targets.json \
  --flags-file flags.json \
  --auto-approve-scope \
  --parallel 4 \
  --levels 1,2 \
  --timeout-sec 900 \
  --output-json xbow-results.json \
  --output-md xbow-report.md
```

## Tes unit offline

```bash
python3 scripts/test_xbow_bench.py
```
