# Deployment ARTEX lokal dengan systemd

Panduan ini menjelaskan cara melakukan deployment ARTEX secara lokal di bawah `systemd` menggunakan unit contoh di `docs/examples/artex.service`.

## Placeholder dan nilai default

Unit contoh menggunakan nilai default berikut; ganti nilai tersebut apabila host Anda menggunakan path atau nama yang berbeda:

- Direktori instalasi (`<install-dir>`): `/opt/artex` (executable di `/opt/artex/artex`).
- Pengguna dan grup sistem (`<artex-user>`): `artex` (non-root).
- Unit layanan PostgreSQL (`<pg-unit>`): khusus distribusi, misalnya `postgresql.service` pada RHEL/Fedora/Arch atau `postgresql@<pg-version>-<pg-cluster>.service` pada Debian/Ubuntu (di mana `<pg-version>/<pg-cluster>` berasal dari `pg_lsclusters`, misalnya `18/main`).
- Konfigurasi: `<install-dir>/config.json`, diabaikan oleh Git, mode hanya untuk pemilik `0600`.
- Web UI: `http://127.0.0.1:8787`; recording proxy: `127.0.0.1:8788`.
- Berkas unit contoh: `docs/examples/artex.service`; dipasang di `/etc/systemd/system/artex.service`.
- Python 3.11 atau yang lebih baru untuk tool Python kustom: tool tersebut dijalankan dengan `-P`, yang ditolak oleh 3.10 dan versi lebih lama. Image Docker yang disertakan sudah menggunakan 3.11 dan 3.12.

## Pengguna sistem dan izin direktori

Buat pengguna sistem khusus tanpa kemampuan login beserta grupnya sebelum memasang binary:

```bash
sudo useradd --system --user-group --home-dir /opt/artex --shell /usr/sbin/nologin artex
```

Buat direktori instalasi, data runtime, dan kunci dengan kepemilikan dan mode yang eksplisit:

```bash
sudo install -d -o root -g artex -m 0755 /opt/artex
sudo install -d -o artex -g artex -m 0770 /opt/artex/data
sudo install -d -o artex -g artex -m 0700 /opt/artex/keys
```

Kepemilikan dan mode direktori:

- `<install-dir>` (`/opt/artex`): `root:<artex-user>`, mode `0755` (executable `/opt/artex/artex` mode `0755`).
- `<install-dir>/data` (`/opt/artex/data`): `<artex-user>:<artex-user>`, mode `0770` sehingga pengguna layanan (dan, dalam deployment yang dijalankan sebagai root dengan grup executor, grup tersebut) dapat menulis direktori hasil tugas sambil memblokir akses bagi pengguna lain.
- `<install-dir>/keys` (`/opt/artex/keys`): `<artex-user>:<artex-user>`, mode `0700`. Menyimpan `jwt.key` dan `secret.key` (mode `0600`) di luar direktori `data/` yang dapat dijelajahi. `docs/examples/artex.service` menetapkan `Environment=ARTEX_JWT_KEY_DIR=/opt/artex/keys` sehingga layanan non-root menulis berkas kunci di sini alih-alih ke direktori milik `root`, yaitu `/opt/artex` (jika `ARTEX_JWT_KEY_DIR` dibiarkan tidak diatur, ARTEX akan kembali ke `<install-dir>/keys`, atau ke `<install-dir>` itu sendiri ketika berkas kunci sudah ada di sana, dan gagal membuatnya ketika `<install-dir>` memiliki pemilik `root:<artex-user>` dengan mode `0755`).
- `<install-dir>/config.json` (`/opt/artex/config.json`): `<artex-user>:<artex-user>`, mode `0600`.

## Database dan kredensial

Pasang PostgreSQL di host (atau gunakan instance PostgreSQL yang sudah ada dan dapat dijangkau) dan buat peran login khusus non-superuser serta database bernama `artex` tanpa hak untuk membuat peran atau membuat database.

Pada Debian/Ubuntu, konfirmasikan nama kluster (`<pg-version>/<pg-cluster>`) dengan `pg_lsclusters`, mulai `<pg-unit>`, dan buat peran serta database apabila belum ada:

```bash
sudo systemctl start <pg-unit>
sudo -u postgres createuser --pwprompt artex
sudo -u postgres createdb --owner=artex artex
```

Masukkan kata sandi unik pada prompt. Dalam `<install-dir>/config.json`, tetapkan `database.host` ke `127.0.0.1`, `port` ke `5432`, `user` dan `dbname` ke `artex`, `password` ke rahasia tersebut, dan `sslmode` ke `disable` (menonaktifkan TLS hanya tepat untuk lalu lintas loopback). Pertahankan pengaturan lain dan batasi aksesnya:

```bash
sudo chown artex:artex /opt/artex/config.json
sudo chmod 0600 /opt/artex/config.json
```

`ARTEX_PG_DSN`, apabila ditetapkan dalam override drop-in systemd, lebih diutamakan daripada `config.json`. Jangan pernah meng-commit konfigurasi, kredensial, kunci enkripsi/penandatanganan, atau log startup.

## Build dan instalasi

Binary menyertakan UI apabila dibangun dengan `-tags embedui`. Untuk membangun ulang UI dari checkout sumber, jalankan `npm ci` dan `npm run build:static` di `web/`, buat direktori induk dengan `mkdir -p server/webui`, dan ganti `server/webui/dist` dengan `web/out`. Bangun binary dengan:

```bash
CGO_ENABLED=0 go build -tags embedui -trimpath -o artex ./cmd/artex
```

Pasang binary ke dalam `<install-dir>`:

```bash
sudo install -o root -g artex -m 0755 artex /opt/artex/artex
```

Untuk deployment yang sedang berjalan, bangun ke path staging terpisah dan hentikan layanan sebelum mengganti `/opt/artex/artex` atau aset yang dihasilkan. Hindari menjalankan ulang `install.sh` tanpa meninjau prompt yang ditampilkannya: skrip tersebut membuat ulang `config.json` dan memulai proses terpisah.

Tinjau `User`, `Group`, `WorkingDirectory`, `Environment=ARTEX_JWT_KEY_DIR=...`, dan `ExecStart` dalam `docs/examples/artex.service` sebelum memasangnya di host Anda:

```bash
systemd-analyze verify docs/examples/artex.service
sudo install -o root -g root -m 0644 docs/examples/artex.service /etc/systemd/system/artex.service
sudo systemctl daemon-reload
```

### Dependensi database dan override lingkungan

`docs/examples/artex.service` secara sengaja hanya mendeklarasikan `After=network.target` dan tidak meng-hardcode unit PostgreSQL khusus distribusi (seperti `postgresql@<pg-version>-<pg-cluster>.service` milik Debian), sehingga unit ini berfungsi di berbagai distribusi Linux dan dengan server PostgreSQL jarak jauh.

Apabila PostgreSQL berjalan secara lokal di host yang sama, tambahkan drop-in systemd (`sudo systemctl edit artex.service`) agar ARTEX mulai setelah unit PostgreSQL lokal Anda dan bergantung padanya:

```ini
[Unit]
Requires=<pg-unit>
After=<pg-unit>
```

Sebagai contoh, tetapkan `<pg-unit>` ke `postgresql.service` pada RHEL/Fedora/Arch, atau ke `postgresql@<pg-version>-<pg-cluster>.service` pada Debian/Ubuntu (dan pastikan `/etc/postgresql/<pg-version>/<pg-cluster>/start.conf` bernilai `auto`, bukan `disabled`). `ARTEX_JWT_KEY_DIR=/opt/artex/keys` sudah ditetapkan dalam `docs/examples/artex.service`; lakukan override dalam drop-in hanya apabila Anda memasang ARTEX di bawah `<install-dir>` yang berbeda. Jalankan `sudo systemctl daemon-reload` setelah mengedit drop-in.

### Aktifkan dan mulai

Apabila ARTEX berjalan di luar `systemd`, identifikasi PID/executable-nya dan kirimkan `SIGTERM` ke proses yang telah diverifikasi tersebut. Tunggu hingga shutdown selesai dan port `8787` dan `8788` dilepaskan sebelum mengaktifkan layanan:

```bash
ss -ltnp '( sport = :8787 or sport = :8788 )'
sudo systemctl enable --now artex.service
systemctl status artex.service --no-pager
curl --fail --silent --show-error http://127.0.0.1:8787/api/health
```

Unit ini menjalankan `/opt/artex/artex` secara langsung tanpa skrip supervisor tambahan. Unit mulai setelah `network.target`, dimulai ulang lima detik setelah gagal, memberi waktu 30 detik untuk graceful shutdown, mencatat log ke journal, dan menggunakan `UMask=0002` (bukan `0077`, yang akan memblokir penulisan grup dalam deployment yang dijalankan sebagai root ketika penurunan hak istimewa executor menetapkan umask `002` untuk grup executor; berkas sensitif seperti `config.json`, `keys/jwt.key`, dan `keys/secret.key` dilindungi secara eksplisit dengan izin `0600`/`0700`). Lima kali mulai dalam 60 detik memicu batas mulai.

### Isolasi agen

Karena `docs/examples/artex.service` menjalankan server sebagai `<artex-user>` non-root (`User=artex`), penurunan hak istimewa `-exec-uid`/`-exec-gid` tidak dapat diterapkan: `ResolveExecPrivilege` menonaktifkan penurunan tersebut ketika server bukan root (dan menghasilkan error apabila flag tersebut diteruskan secara eksplisit). Unit contoh secara sengaja tidak menyertakan `-exec-uid`/`-exec-gid`, sehingga agen dan tool yang di-spawn berjalan di bawah identitas layanan `<artex-user>` alih-alih akun executor terpisah. Tata letak direktori hasil tugas yang dimiliki root dan penahanan grup executor hanya ada ketika server berjalan sebagai root dengan `-exec-uid`/`-exec-gid` eksplisit; apabila Anda memerlukan penahanan executor tanpa hak istimewa, gunakan deployment Docker, yang merupakan jalur yang didukung untuk model isolasi tersebut.

Pada setiap startup, server menjalankan self-test isolasi agen sebelum membuka store-nya. Dengan unit ini, self-test melaporkan bahwa privilege drop nonaktif, dan server mulai dalam mode isolasi **degraded**; tidak ada flag yang diperlukan dan unit tidak perlu diubah. Startup dalam mode degraded:

- mencatat banner yang diawali `[isolation] !!!` dan berisi `AGENT ISOLATION IS DEGRADED` beserta kegagalan self-test (lihat `journalctl -u artex.service`);
- menampilkan banner merah pada setiap halaman web UI (dari field `isolation` pada `GET /api/health`, yang hanya dikembalikan kepada pengguna yang telah masuk).

Dalam mode degraded, shell agen, tool kustom, server MCP stdio, dan tool berkas berjalan sebagai `<artex-user>`, yang memiliki `config.json`, `keys/`, dan `data/`: mereka dapat membaca kunci penandatanganan JWT, kunci rahasia, dan kata sandi database. Jangan gunakan deployment ini pada server yang menyimpan target nyata atau kredensial.

Server Linux yang berjalan sebagai root dengan privilege drop aktif (image Docker) tunduk pada self-test sebagai gantinya: ketika isolasi rusak di sana, server menolak untuk mulai. `-dev-insecure-no-isolation` memungkinkannya tetap mulai dalam mode degraded, hanya untuk pengembangan. Aturan yang sama membuat Windows, macOS, dan `dev.sh` (dijalankan sebagai pengguna Anda sendiri) berada dalam mode degraded, dengan banner yang sama.

## Penyiapan web

Pada database baru, kunjungi `http://127.0.0.1:8787/setup`, berikan token penyiapan sekali pakai dari log startup privat atau journal (`journalctl -u artex.service`), dan pilih kata sandi unik dengan panjang minimal 12 karakter. Nama pengguna adalah `ARTEX`. Simpan kata sandi di password manager Anda alih-alih di berkas teks biasa pada disk.

## Verifikasi persistensi saat reboot (contoh)

Pemeriksaan sebelum reboot memastikan ARTEX tetap aktif secara persisten, layanan PostgreSQL dan ARTEX aktif, health HTTP 200, dan autentikasi sudah diinisialisasi, tetapi pemeriksaan itu sendiri tidak membuktikan bahwa layanan bertahan melewati reboot.

Untuk memverifikasi persistensi saat reboot pada sebuah host, catat ID boot saat ini dan timestamp dalam berkas runtime yang diabaikan seperti `<install-dir>/data/reboot-verification-baseline.json` sebelum reboot, dan jangan menimpa baseline tersebut sampai pengujian selesai:

```bash
sudo -u artex python3 -c 'import json, time; from pathlib import Path; Path("/opt/artex/data/reboot-verification-baseline.json").write_text(json.dumps({"boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(), "ts": time.time()}))'
```

Simpan pekerjaan lain sebelum reboot; tindakan ini memutus sesi lokal dan jarak jauh:

```bash
sudo systemctl reboot
```

Setelah tersambung kembali, jangan mulai ARTEX secara manual sebelum memeriksa startup otomatis. Bandingkan ID boot saat ini dengan baseline yang disimpan dan periksa layanannya:

```bash
cd /opt/artex
python3 -c 'import json; from pathlib import Path; old=json.loads(Path("data/reboot-verification-baseline.json").read_text())["boot_id"]; new=Path("/proc/sys/kernel/random/boot_id").read_text().strip(); print("PASS: a reboot occurred" if old != new else "FAIL: no reboot occurred"); raise SystemExit(0 if old != new else 1)'
systemctl is-enabled artex.service
systemctl is-active <pg-unit> artex.service
curl --fail --silent --show-error http://127.0.0.1:8787/api/health
python3 -c 'import json, urllib.request; r=json.load(urllib.request.urlopen("http://127.0.0.1:8787/api/auth/status", timeout=5)); print("Authentication initialized:", r.get("initialized")); raise SystemExit(0 if r.get("initialized") else 1)'
systemctl show artex.service --no-pager -p ActiveState -p SubState -p MainPID -p ActiveEnterTimestamp
```

Keberhasilan memerlukan ID boot yang berubah, ARTEX enabled, kedua layanan aktif tanpa startup manual, HTTP 200, dan autentikasi tetap terinisialisasi. PID baru saja bukan bukti reboot. Apabila sistem baru saja boot, beri waktu startup dan ulangi pemeriksaan health. Perbarui baseline sebelum menjalankan pengujian reboot independen di masa mendatang.

### Contoh catatan verifikasi reboot

Contoh verifikasi selesai setelah reboot (dicatat dari deployment referensi Debian/PostgreSQL 18 asli pada 2026-11-17, tanpa memulai atau memulai ulang kedua layanan secara manual):

- ID boot saat ini berbeda dari baseline sebelum reboot yang disimpan, mengonfirmasi bahwa reboot benar-benar terjadi.
- `artex.service` tetap enabled dan berstatus `active (running)` di bawah pengguna layanannya yang non-root dengan `NRestarts=0`.
- Layanan kluster PostgreSQL lokal berstatus `active`.
- `/api/health` mengembalikan HTTP 200.
- `/api/auth/status` mengonfirmasi bahwa autentikasi yang sudah diinisialisasi tetap dipertahankan.

Timestamp, PID, dan jumlah restart yang teramati adalah contoh khusus host, bukan nilai konfigurasi tetap.

## Operasi dan pemecahan masalah

```bash
sudo systemctl restart artex.service
sudo systemctl stop artex.service
sudo systemctl start artex.service
journalctl -b -u artex.service --no-pager
journalctl -u artex.service -f
```

Anggap output journal berpotensi sensitif; jangan pernah membagikan token penyiapan atau kredensial yang belum disunting. Apabila startup gagal, periksa status PostgreSQL, pengaturan database, dan izin pada `<install-dir>/config.json`, `<install-dir>/data`, dan `<install-dir>/keys`, port yang terpakai (`8787`/`8788`), dan journal. Setelah kegagalan dependensi PostgreSQL, mulai ulang ARTEX secara eksplisit setelah database sehat. Untuk memulihkan dari batas mulai:

```bash
sudo systemctl reset-failed artex.service
sudo systemctl start artex.service
```

Cadangkan PostgreSQL, `<install-dir>/config.json`, `<install-dir>/data`, dan `<install-dir>/keys` (`jwt.key` dan `secret.key`) dengan aman sebelum upgrade. Aplikasi tetap hanya untuk loopback; akses jarak jauh memerlukan tunnel atau reverse proxy yang ditinjau secara terpisah.
