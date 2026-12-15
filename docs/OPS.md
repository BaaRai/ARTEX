# Operasi ARTEX

## 1. Memulai

Docker (disarankan):

```bash
cp .env.example .env          # set POSTGRES_PASSWORD and ARTEX_RUNNER_TOKEN; optionally an LLM key
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

Build `--profile build-only` wajib dijalankan: `artex-worker` dan `artex-egress-proxy` adalah layanan build-only yang dibuat runner untuk setiap task, dan perintah `docker compose up -d --build` biasa akan melewatkannya (task pertama kemudian gagal dengan `No such image: artex-egress-proxy:local`, #900).

Buka `http://localhost:8787`. Kunjungan pertama ke `/setup` akan meminta setup token sekali pakai yang tercetak di konsol startup server (stderr). Compose mengumpulkan stream ini untuk perintah di atas. Log aplikasi yang tersimpan hanya mencatat bahwa token telah diterbitkan. Hapus baris yang berisi token sebelum membagikan log startup atau tangkapan layar.

Dari kode sumber (tanpa UI tertanam):

```bash
go run ./cmd/artex                       # backend only, 127.0.0.1:8787
cd web && npm run dev                    # UI on :5173, /api proxied to the backend
# or: ./dev.sh                           # both, plus the traffic proxy on :8788
```

Proses mencetak satu baris `[config] snapshot {...}` saat startup. Baris ini adalah catatan acuan konfigurasi yang berlaku: path config, sumber DSN dan DSN yang **disensor**, direktori data, skill, dan key, alamat listen, proxy, profil noise, batas untrusted-output, dan proxy tepercaya. Nilai password atau token tidak pernah dicatat di sana.

## 2. Urutan prioritas konfigurasi

| Pengaturan | Urutan resolusi | Kode |
| --- | --- | --- |
| File config | `ARTEX_CONFIG` → `./config.json` → `config.json` di samping binary | `config.Path` |
| PostgreSQL DSN | `ARTEX_PG_DSN` → `ARTEX_PG_HOST` / `ARTEX_PG_PORT` / `ARTEX_PG_USER` / `ARTEX_PG_PASSWORD` / `ARTEX_PG_DBNAME` / `ARTEX_PG_SSLMODE` → `database.dsn` → `host/port/user/password/dbname` hasil rakitan | `config.PostgresDSN` |
| Direktori skill | `ARTEX_SKILL_DIR` → `skill_dir` → `<binary dir>/skills` | `config.SkillDir` |
| Direktori kunci JWT / secret | `ARTEX_JWT_KEY_DIR` → `<binary dir>` bila `jwt.key` atau `secret.key` sudah ada di sana (instalasi dari sebelum `keys/` menjadi default) → `<binary dir>/keys` (tidak pernah direktori data yang dapat ditelusuri) | `config.KeyDir` |
| Kunci enkripsi secret | `ARTEX_SECRET_KEY` → `<key dir>/secret.key` → file kunci yang baru dibuat | `db.InitSecrets` |
| Profil noise | `ARTEX_NOISE_PROFILE` (`off` sebagai default; `quiet`, `balanced`, `aggressive`), juga dapat diatur di UI | `egress.ProfileFromEnv` |
| Batas untrusted-output | aktif secara default; `ARTEX_UNTRUSTED_BOUNDARY=0\|false\|off\|no` menonaktifkannya | `agent/untrusted_boundary.go` |
| Proxy tepercaya untuk rate limit login | `ARTEX_TRUSTED_PROXIES` (IP/CIDR dipisahkan koma; kosong berarti tidak ada yang dipercaya) | `server.ParseTrustedProxies` |
| User agent target | `ARTEX_TARGET_USER_AGENT` (diterapkan oleh profil noise selain `off`) | `egress.ProfileByName` |
| Anggaran | `ARTEX_TASK_BUDGET_TOKENS` / `_TURNS`, `ARTEX_INTENT_BUDGET_TOKENS` / `_TURNS` | `agent/budget.go` |
| Tes live model judge | `ARTEX_REVIEW_LIVE_CONFIG` (hanya tes integrasi opt-in) | `server/intercept_live_test.go` |

Profil agen, provider, notifikasi, dan pengaturan runtime lainnya berada di database dan diedit di **System → LLM / Settings / Notify**, bukan di `config.json`.

## 3. Pencadangan dan pemulihan

```bash
scripts/backup.sh                       # database dump only, 14 rotations
scripts/backup.sh --with-data --keep 30 # also archive the data/ bind mount
```

Dump berjalan di dalam layanan compose `postgres`, sehingga tidak perlu `psql` di host. Pulihkan ke database kosong:

```bash
gunzip -c backups/artex-db-<ts>.sql.gz | docker compose exec -T postgres \
  sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

Cadangkan juga direktori kunci: tanpanya, JWT tidak dapat diverifikasi dan secret tersegel tidak dapat didekripsi. Simpan di luar cadangan database tetapi dengan kontrol akses yang sama.

Migrasi skema hanya ke depan (`db/migrations/`, aturan di `db/db.go`): tidak ada down migration. Binary yang lebih lama menolak untuk start pada database yang memiliki migrasi yang tidak disertakannya. Untuk rollback upgrade, buat dump sebelum upgrade, lalu pulihkan dump tersebut ke database kosong dan jalankan rilis sebelumnya.

Saat menguji proses restore dengan v0.7.0, biarkan server ARTEX tetap berhenti bila task dan integrasi hasil pulihan harus tetap idle. Rilis ini tidak memiliki mode konsol read-only. Saat startup, server memulai scheduler, memulihkan task yang memenuhi syarat, dan memulai penemuan tool untuk server MCP yang aktif dengan cache tool kosong. Untuk memverifikasi catatan tersimpan tanpa memulai pekerjaan ini, periksa salinan PostgreSQL hasil pulihan dalam transaksi read-only.

## 4. Rotasi kunci

- **`jwt.key`**: kunci penandatanganan untuk token sesi HS256 selama 7 hari. Menggantinya membatalkan semua sesi yang ada; semua pengguna harus login kembali. File kunci yang ada tidak pernah ditimpa saat startup (`loadOrCreateJWTKey`).
- **`secret.key`** (atau `ARTEX_SECRET_KEY`): kunci AES-256-GCM untuk API key, MCP env, kredensial task, dan header auth hasil tangkapan. Startup tidak pernah menimpa kunci yang sudah ada. Jika kunci berubah, nilai yang disegel dengan kunci lama tidak dapat didekripsi (kode mengembalikan error daripada membocorkan ciphertext sebagai plaintext). Masukkan kembali secret tersebut di UI, atau siapkan kunci sebelumnya sampai migrasi selesai.

Rencanakan jendela maintenance singkat untuk rotasi mana pun.

## 5. Diagnostik dan verifikasi lokal

- `GET /api/health`: liveness, versi build, dan kesehatan provider.
- `GET /api/logs`, `GET /api/logs/stream`: sink log backend live; UI menampilkannya di **System → Logs**. Baris snapshot startup juga ada di sini.
- Saat startup, log sink memberi waktu lima detik untuk memulihkan 100 baris terakhir.
  Jika stderr melaporkan `[logsink] db restore`, stream live tetap berfungsi dan
  writer melanjutkan dengan entri antre. Setiap insert database memiliki
  deadline lima detik sendiri. Cocokkan `[logsink] db write: timeout seq=…` atau
  `[logsink] db write: failed seq=…` dengan `seq` entri live dalam proses yang sama.
  Hanya `db_id` yang bertahan setelah restart. Insert yang timeout mungkin sudah
  commit, sehingga writer melewatkan retry untuk menghindari baris duplikat.
  Antrean penuh atau shutdown juga dapat meninggalkan celah dalam riwayat tersimpan.
- `GET /api/logs/history` mengembalikan entri tersimpan dari yang terlama lebih dulu. Gunakan
  `db_id` entri pertama sebagai `before` untuk membaca halaman lebih lama berikutnya selama `has_more` bernilai true.
  Pembacaan database memiliki timeout lima detik, termasuk waktu menunggu
  koneksi. HTTP 504 menunjukkan timeout. Untuk HTTP 500, periksa stderr
  server untuk `[logsink] history read`. Pemutusan koneksi membatalkan pembacaan.
- `scripts/verify.sh`: menjalankan ulang pemeriksaan CI secara lokal (gofmt, build, vet, test,
  web type-check dan unit test, shellcheck, pemeriksaan python). `--full` menambahkan `-race` dan
  build statis web; `--go-only` / `--web-only` mempersempit cakupan run.
- `./scripts/backup.sh --help`: opsi backup.

Bila Postgres tidak dikonfigurasi, test yang bergantung pada database akan melewatkan dirinya sendiri; perilaku ini memang diharapkan. Atur `ARTEX_PG_DSN` untuk menjalankannya. CI menggunakan `go test -p 1 ./...` karena paket test berbagi satu layanan Postgres dan menggunakan database per paket dengan sufiks (`SuffixTestDatabase`).

## Rotasi `jwt.key` dan `secret.key`

Jalankan `scripts/rotate-secrets.sh` kapan pun material kunci mungkin telah terpapar (misalnya setelah berjalan tanpa isolasi atau setelah insiden):

```bash
# With PostgreSQL (re-encrypts all enc:v1:* rows and bumps auth.password_version atomically):
ARTEX_PG_DSN="$ARTEX_PG_DSN" scripts/rotate-secrets.sh --key-dir ./keys

# Inside Docker Compose:
docker compose exec artex /app/scripts/rotate-secrets.sh --key-dir /app/keys --dsn "$ARTEX_PG_DSN" --artex-bin /app/artex
docker compose restart artex
```

Yang dilakukan script:
1. Memperketat `--key-dir` menjadi `0700` dan menyiapkan file `jwt.key` dan `secret.key` baru
   di direktori yang sama dengan `umask 077` (`0600`).
2. Mengenkripsi ulang setiap kolom tersegel dan pengaturan secret di PostgreSQL dari
   `secret.key` lama ke `secret.key` baru dan menaikkan `auth.password_version`
   dalam satu transaksi database **sebelum** memindahkan `secret.key` ke tempatnya.
   Jika transaksi database gagal, kedua file kunci tidak berubah.
3. Mengganti `secret.key` dan `jwt.key` secara atomik melalui `mv` dan melakukan `fsync` pada direktori.
4. Membatalkan semua sesi JWT yang ada (baik dengan mengganti `jwt.key` maupun dengan
   menaikkan `auth.password_version`). Restart ARTEX segera setelahnya agar
   server yang berjalan memuat kunci baru.
