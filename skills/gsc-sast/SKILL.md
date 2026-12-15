---
name: gsc-sast
description: Bila kode sumber target, repo Git, manifest dependensi, atau artefak build terekspos, panggil GSC MCP untuk pemindaian SAST/SCA/rahasia yang menghasilkan temuan tingkat kode yang dapat diverifikasi dengan verifikasi PoC.
---

# GSC SAST: Pemindaian kode statis

Untuk pengguna dengan **instans GSC yang telah di-deploy**. Hubungkan GSC via MCP agar agen ARTEX dapat menjalankan pemindaian keamanan statis pada **aset kode** yang ditemukan selama uji penetrasi, menutup celah antara permukaan eksternal (recon/DAST) dan masalah internal kode.

`GSC_ALLOWED_ROOTS` membatasi jalur yang dapat dipindai; `scan_repo` hanya menerima direktori di bawahnya. Bila tidak diatur, GSC menerapkan kebijakan bawaannya. Tetapkan secara eksplisit di production.

## 0. Prasyarat

GSC dikirim sebagai image Docker publik (engine + layanan MCP + sandbox PoC).
Deploy via image, tanpa perlu checkout source atau image sandbox tambahan.

- **Image**: `ghcr.io/poliakarmai/gsc-scanner`, **di-pin berdasarkan digest** (jangan pernah gunakan tag yang dapat berubah seperti `:latest` atau `:v1`):
  ```bash
  IMAGE=ghcr.io/poliakarmai/gsc-scanner@sha256:d56381e83e300dcbca06ad17475d877a648a0f59263f45330da9d7d4c4c3bf05
  docker pull "$IMAGE"
  ```
- **Volume state**: `scan_repo` menyimpan temuan ke SQLite (`/app/.hermes/state`). Pasang volume yang dapat ditulis: `-v gsc-state:/app/.hermes/state`.
- **Sandbox (bwrap)**: `verify_finding` menjalankan PoC di dalam sandbox bubblewrap (namespace mount/pid/net/user, env kosong, pohon sistem read-only). Membutuhkan dua flag container:
  ```bash
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined
  ```
  Tanpa flag tersebut kernel menolak user namespace dan `verify_finding` mengembalikan `status: "unavailable"`, artinya "PoC tidak dijalankan", BUKAN "tidak ada kerentanan ditemukan".

`unavailable` = PoC **tidak dijalankan**. Hanya `verified` / `not_reproducible` yang merupakan temuan pada kode. Jangan pernah gunakan `GSC_ALLOW_HOST_POC=1`, itu menjalankan PoC pada host tanpa isolasi. Jangan pernah mount `docker.sock`: itu memberikan akses PoC ke daemon host setara root, bukan isolasi.

## 1. Penyiapan

### 1.1 Deploy GSC MCP

Layanan MCP GSC menggunakan Streamable HTTP (respons SSE), endpoint default `/mcp`.
Untuk deployment pada host yang sama (ARTEX + GSC pada satu mesin), bind hanya ke loopback host. Token berjalan melalui HTTP biasa, jangan pernah mengeksposnya ke jaringan:

```bash
IMAGE=ghcr.io/poliakarmai/gsc-scanner@sha256:d56381e83e300dcbca06ad17475d877a648a0f59263f45330da9d7d4c4c3bf05
docker run --rm \
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  -p 127.0.0.1:8001:8001 \
  -v /data/targets:/data:ro \
  -v gsc-state:/app/.hermes/state \
  -e GSC_MCP_TOKEN=<random-token> \
  -e GSC_ALLOWED_ROOTS=/data \
  "$IMAGE" mcp --transport http --host 0.0.0.0 --port 8001
```

`--host 0.0.0.0` memungkinkan server menerima koneksi yang datang melalui bridge Docker. `-p 127.0.0.1:8001:8001` membatasi bind sisi host ke loopback, port tersebut TIDAK terekspos ke jaringan.

Bila GSC dan ARTEX berada pada mesin yang berbeda, jangan gunakan `--host 0.0.0.0` dengan HTTP biasa dan token, gunakan terminasi TLS atau reverse proxy (nginx/caddy dengan HTTPS yang diterminasi ke loopback), atau tunnel SSH untuk membawa port remote ke loopback lokal.

### 1.2 Konfigurasikan ARTEX MCP

Di ARTEX: **System → MCP → Add Server**, isi formulir:

- **Transport**: `http (remote)`
- **Name**: `gsc`
- **URL**: `http://127.0.0.1:8001/mcp`
- **Header request** (satu `KEY=VALUE` per baris):
  ```
  Authorization=Bearer <GSC_MCP_TOKEN>
  ```

Simpan dan muat ulang. Konfirmasikan daftar tool mencakup `mcp__gsc__scan_repo`, `mcp__gsc__verify_finding`, dst.

---

## 2. Alat

| Tool | Tujuan |
| --- | --- |
| `mcp__gsc__scan_repo` | Jalankan pemindaian GSC pada jalur repo lokal; mengembalikan ringkasan severity + temuan teratas |
| `mcp__gsc__scan_diff` | Pindai hanya file yang berubah relatif terhadap base git (tinjauan PR) |
| `mcp__gsc__list_findings` | Baca cepat temuan terbaru dari database GSC (tanpa pemindaian ulang) |
| `mcp__gsc__verify_finding` | Jalankan ulang PoC sebuah temuan di sandbox; laporkan apakah masih dapat dieksploitasi |
| `mcp__gsc__get_finding` | Ambil detail lengkap untuk satu temuan (rule, lokasi, perbaikan, confidence) |
| `mcp__gsc__list_detectors` | Daftar detector engine pemindaian yang tersedia (ID rule + bahasa) |

Semua tool bersifat read-only: tool tidak memodifikasi kode target, melakukan auto-fix, atau membuka PR. Temuan ditujukan untuk konfirmasi manusia. Juga tersedia: `mcp__gsc__verify_findings` (verifikasi batch), `mcp__gsc__verify_fix`, `mcp__gsc__get_poc`, `mcp__gsc__doctor` (pemeriksaan mandiri: sandbox, volume, downgrade root).

---

## 3. Alur kerja umum

### 3.1 Temukan source / repo → pemindaian statis

Bila recon menemukan source yang terekspos (kebocoran `.git`, repo publik, tarball source, file bundle front-end `.map`, manifest dependensi seperti `package.json` / `requirements.txt`):

1. Tempatkan source di direktori lokal (harus berada di bawah `GSC_ALLOWED_ROOTS`)
2. `mcp__gsc__scan_repo(repo_path=<path>)`
3. Baca `rule_id` / `file` / `line` CRITICAL/HIGH dari daftar `top`

### 3.2 Gunakan secret / kredensial yang ditemukan untuk langkah berikutnya

Temuan GSC berupa kunci hardcoded, string koneksi DB, secret JWT, kunci provider cloud, alamat internal, perlakukan ini sebagai **petunjuk permukaan serangan** (bypass auth, privilege escalation, SSRF ke jaringan internal), bukan sebagai kerentanan itu sendiri. Selalu jalankan `mcp__gsc__verify_finding` terlebih dahulu.

### 3.3 Verifikasi apakah sebuah temuan dapat dieksploitasi

`mcp__gsc__verify_finding(repo_path=<path>, finding_key=<key>)` menjalankan PoC di sandbox, mengembalikan `verified` / `not_reproducible`. Hanya temuan `verified` yang masuk ke laporan, hit rule statis bukan kerentanan yang terkonfirmasi.

---

## 4. Batasan & catatan

- **Read-only**: GSC MCP tidak pernah menulis ke target, melakukan auto-fix, atau membuka PR. Temuan hanya untuk konfirmasi manusia.
- **Authorization**: Hanya pindai target yang berhak. Hormati scope proyek dan batasan rate.
- **Paths**: `scan_repo` menolak jalur di luar `GSC_ALLOWED_ROOTS`.
- **Semantics**: GSC adalah pemindaian **statis** (tingkat source), komplementer terhadap permukaan dinamis ARTEX (recon/DAST/traffic). Gunakan temuan untuk validasi silang, bukan sebagai pengganti konfirmasi dinamis.
