# Instal ARTEX

[English](INSTALL.md) · [Bahasa Indonesia](INSTALL.id.md) · [Deutsch](INSTALL.de.md) · [日本語](INSTALL.ja.md) · [Русский](INSTALL.ru.md) · [简体中文](INSTALL.zh-CN.md)

> Terjemahan bahasa Indonesia dari [INSTALL.md](INSTALL.md). Versi bahasa Inggris adalah rujukan resmi jika ada perbedaan.

ARTEX di-host sendiri. Setup yang didukung adalah Docker Compose, yang menjalankan ARTEX dan
PostgreSQL sekaligus. Kamu membutuhkan API key LLM untuk eksplorasi, tetapi konsol tetap bisa start
tanpanya dan key bisa ditambahkan nanti di UI.

| Jalur | Kebutuhan | Pakai ketika |
| --- | --- | --- |
| Skrip sekali klik | Docker dengan Compose v2, atau Go 1.26 dan Node 22 | Kamu ingin skrip memilih Docker atau build lokal |
| Docker Compose | Docker Engine 28+ atau Docker Desktop, Compose v2, buildx | Kamu ingin melihat dan mengendalikan setiap langkah |
| Binary siap pakai atau build dari sumber | Go 1.26, Node 22, PostgreSQL yang sudah ada, Linux yang dijalankan sebagai root | Kamu tidak bisa menjalankan Docker atau ingin satu binary |

## Kebutuhan

- Docker Engine dengan plugin Compose v2 dan plugin buildx. Docker Desktop mencakup keduanya.
  Build dari checkout berhenti di `failed to parse platform` jika buildx tidak ada.
- Rootless Podman berfungsi sebagai container engine selama socket API-nya dapat dijangkau sebagai
  Unix socket. Runner selalu melakukan dial ke `/var/run/docker.sock` di dalam container-nya, dan
  Compose me-mount sisi host dari `ARTEX_DOCKER_SOCK`; `install.sh` dan `update.sh` mencari socket
  Podman rootless (`podman info`), memvalidasinya, dan menuliskannya ke `.env`. Set
  `ARTEX_DOCKER_SOCK` sendiri untuk path engine lain. Networking tugas, batas cgroup, port
  publishing dan kepemilikan workspace di rootless Podman belum terverifikasi (#799; tindak
  lanjut #742), jadi skrip masih memberi peringatan alih-alih mengklaim dukungan penuh.
- PostgreSQL 16 dijalankan oleh file Compose. Binary lokal atau container standalone membutuhkan
  database yang sudah ada.
- API key Anthropic atau OpenAI-compatible untuk eksplorasi. Bisa diatur di `.env` atau nanti di
  **System, LLM**.
- Port 8787 (konsol) dan 8788 (proxy perekam) bebas di host.

## Opsi 1: skrip sekali klik (disarankan)

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

Pilih **1) all-Docker**. Skrip membuat `.env`, menjalankan stack dan mencetak URL-nya. Skrip juga
dapat menginstal Docker pada distribusi Linux yang didukung.

Buka <http://localhost:8787>. Pada kunjungan pertama, `/setup` meminta setup token sekali pakai
yang dicetak saat startup:

```bash
docker compose logs artex | grep "Setup token"
```

## Opsi 2: Docker Compose manual

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
[ -f .env ] || cp .env.example .env   # set POSTGRES_PASSWORD, optionally an LLM key
# set ARTEX_RUNNER_TOKEN too: Compose refuses to start while it is empty
# (openssl rand -hex 32)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

`ARTEX_RUNNER_TOKEN` sengaja kosong di `.env.example`: itu secret yang dipakai bersama oleh panel
dan runner, jadi setiap instalasi butuh nilainya sendiri. Tempel hasil `openssl rand -hex 32`
setelah `ARTEX_RUNNER_TOKEN=` sebelum perintah `docker compose` pertama. Di PowerShell, yang mungkin
tidak punya `cp` dan `openssl`, dua langkah yang sama adalah:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }   # keeps an existing .env
$b = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
-join ($b | ForEach-Object { $_.ToString('x2') })   # paste the output after ARTEX_RUNNER_TOKEN=
```

Kedua perintah build diperlukan: `artex-worker` dan `artex-egress-proxy` adalah layanan build-only
yang dibuat runner per tugas, dan `docker compose up -d --build` biasa melewatinya (tugas pertama
lalu gagal dengan `No such image: artex-egress-proxy:local`, #900).

Buka <http://localhost:8787>, tempel setup token, lalu pilih password konsol.

Periksa stack:

```bash
docker compose ps
docker compose port artex 8787
curl -sS http://127.0.0.1:8787/api/health
```

`/api/health` menjawab `{"ok":true}` tanpa sesi. `docker compose port` seharusnya menampilkan
`127.0.0.1:8787`.

### Docker Desktop di Windows dan macOS

Docker Desktop menyajikan bind mount host dengan cara yang menggagalkan self-test isolasi agent,
sehingga container `artex` bisa restart berulang dengan `self-test failed`. Lapisi dengan file
named-volume:

```bash
# From this checkout — the build-only sandbox images need an explicit build (#900):
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```

Gunakan pasangan `-f` yang sama untuk perintah berikutnya (`logs`, `up -d artex`, `down`). Docker
Engine di dalam WSL2 dengan repository di `/mnt/c` mengalami masalah yang sama: gunakan overlay
atau pindahkan checkout ke filesystem native WSL2. Lihat bagian README
[Docker Desktop on Windows and macOS](README.md#docker-desktop-on-windows-and-macos) untuk migrasi
direktori `keys` dan `data` yang sudah ada.

### Akses dari mesin lain

Konsol mengikat `127.0.0.1` secara default. Untuk mengaksesnya dari Windows saat ARTEX berjalan di
WSL, dari server remote, atau dari host lain, pertahankan binding loopback dan gunakan tunnel:

```bash
ssh -L 8787:127.0.0.1:8787 user@server
```

lalu buka <http://localhost:8787> di mesinmu, atau ekspos dengan sengaja:

```bash
# .env
ARTEX_BIND_ADDR=0.0.0.0
```

```bash
docker compose up -d artex
```

Ekspos hanya di balik firewall atau reverse proxy. Setup token melindungi klaim first-run, bukan
konsol setelahnya.

## Jalur instalasi lain

- Binary siap pakai dan arsip rilis: lihat [Installation](README.md#installation) opsi 3 dan 5.
- Build binary dari sumber: lihat opsi 4 di bagian yang sama.
- Image GHCR siap pakai: `0.7.1` dan setelahnya sudah terbit dan bisa di-pull tanpa autentikasi;
  lihat [Compose stack from the prebuilt image](README.md#compose-stack-from-the-prebuilt-image).

## Pemecahan masalah

### `required variable ARTEX_RUNNER_TOKEN is missing a value`

Compose berhenti sebelum build atau start apa pun karena `.env` tidak ada atau baris
`ARTEX_RUNNER_TOKEN=`-nya kosong. `.env.example` tidak membawa token, dan hanya `install.sh` dan
`update.sh` yang membuatnya. Jalankan Compose dari checkout, buat `.env` jika belum ada, dan set
token seperti di [Opsi 2](#opsi-2-docker-compose-manual), yang memuat perintah PowerShell untuk
Windows. Tempel nilai yang tercetak apa adanya: Compose tidak menjalankan perintah yang
ditemukannya di `.env`, jadi baris seperti `ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)` ditolak
saat start.

Jika `.env` sudah berisi token tetapi pesan tetap muncul, shell-mu punya `ARTEX_RUNNER_TOKEN`
kosong sendiri, dan Compose membaca shell sebelum `.env`. Hapus dengan
`unset ARTEX_RUNNER_TOKEN`, atau `Remove-Item Env:ARTEX_RUNNER_TOKEN` di PowerShell.

### `http://localhost:8787` tidak menjawab

1. `docker compose ps` harus menunjukkan `postgres` dan `artex` berjalan, bukan restarting.
2. `docker compose port artex 8787` harus menunjukkan mapping. Jika tidak mencetak apa pun, kamu
   menjalankan file Compose yang salah atau ada override yang menghapus port.
3. `curl -sS http://127.0.0.1:8787/api/health` di host Docker. Jika mengembalikan `{"ok":true}`,
   ARTEX hidup dan masalahnya di networking atau browser.
4. Baca log startup: `docker compose logs --tail=120 artex`. Jangan bagikan setup token.
5. Jika browser tidak berada di host Docker, lihat
   [Akses dari mesin lain](#akses-dari-mesin-lain).

### Container `artex` restart berulang

Cari `self-test failed` atau `crash` di log. Di Docker Desktop, atau dengan Docker Engine di WSL2
pada `/mnt/c`, gunakan [overlay Desktop](#docker-desktop-di-windows-dan-macos). Di Linux native,
periksa bahwa `./data`, `./keys` dan `./skills` berada di filesystem yang menegakkan ownership
POSIX, bukan mount Windows atau 9p.

### SELinux menolak akses ke `./data`, `./keys`, `./skills` atau `/var/run/docker.sock`

Di Fedora, RHEL, Rocky atau Alma dengan SELinux enforcing, bind mount membutuhkan label dan
`artex-runner` memerlukan `label=disable` untuk mengakses socket Docker. Overlay SELinux bersifat
opt-in secara ketat dan tidak dipilih otomatis oleh `./install.sh` maupun `./update.sh`.

Saat memutakhirkan deployment `./data` yang sudah ada, hentikan `artex` terlebih dahulu
(`docker compose stop artex`), pindahkan semua entri di bawah `./data` kecuali `private`, `tasks`,
`egress-audit`, dan `jepa` ke `./data/private/`, lalu jalankan perintah di bawah ini. Lihat
[`INSTALL.md`](INSTALL.md) untuk detail lengkapnya (termasuk `COMPOSE_FILE` dan
`docker-compose.jepa-selinux.yml`).

Lapisi overlay opt-in tersebut (memberi label privat `:Z` ke `./keys` dan `./data/private`, label
bersama `:z` hanya ke `./data/tasks`, `./data/egress-audit` dan `./skills`, serta `label=disable`
dengan `no-new-privileges:true` dan `CHOWN` hanya pada `artex-runner`):

```bash
docker compose -f docker-compose.yml -f docker-compose.selinux.yml up -d
```

Jangan tambahkan `:z` ke `./keys` atau `./data/private`: label bersama memungkinkan container lain
di host membaca kunci enkripsi, indeks trafik, dan transkrip.

### `docker buildx version` gagal

Instal plugin buildx:

- Debian/Ubuntu: `sudo apt-get install docker-buildx-plugin`
- Fedora: `sudo dnf install docker-buildx-plugin`
- macOS dengan Colima: `brew install docker-buildx`

### Build lokal berhenti dengan `agent isolation self-test failed`

Binary yang dijalankan di luar Docker (`./install.sh` opsi 2, `./start.sh`, `./artex`) menjalankan
proses agent sebagai executor tanpa privilege (uid 10001), dan startup fail-closed ketika isolasi
itu tidak dapat diperiksa:

- `the server is not root` atau `the privilege drop is off`: jalankan ARTEX sebagai root, misalnya
  `sudo ./start.sh`.
- `the probe did not run through the Bash shim: exit status 126 ... Permission denied`: direktori
  key adalah direktori binary `artex`, yang dibuat server menjadi 0700, sehingga executor tidak
  dapat menjalankan binary. Build dari checkout ini default ke `keys/` di samping binary. Dengan
  build lama, jalankan dengan `ARTEX_JWT_KEY_DIR="$PWD/keys"`, setelah memindahkan `jwt.key` dan
  `secret.key` yang ada ke `keys/` (tanpa `secret.key` secret tersimpan tidak dapat didekripsi), dan
  `chmod 755` direktori binary sekali.

### `fork/exec /usr/bin/bash: no such file or directory`

Tool Bash agent menjalankan `bash` sebelum menjalankan perintahmu, jadi perintahmu tidak pernah
berjalan. Ini masalah host atau image, bukan error perintah. Di dalam container atau di host:

```bash
ls -l /usr/bin/bash /bin/bash /bin/sh
file /usr/bin/bash
ldd /usr/bin/bash
```

Instal bash jika belum ada (`apt-get install -y bash` di Debian/Ubuntu, `apk add bash` di Alpine).
Jika hanya `/bin/bash` yang ada, buat path yang diharapkan dengan `ln -s /bin/bash /usr/bin/bash`
sebagai root, atau gunakan image Docker resmi yang sudah menyertakan bash. Restart ARTEX setelah
diperbaiki.

### Pojok kanan atas menampilkan `dev`

`dev` berarti build tidak membawa stempel versi, bukan branch yang berbeda. Checkout yang di-build
lewat `install.sh` atau `update.sh` pada main terkini menstempel `ARTEX_VERSION` dari `git describe`
dan `ARTEX_REVISION` dari `git rev-parse HEAD`. Untuk mengidentifikasi build lokal lama, jalankan
`git describe --tags --always --dirty` atau `git rev-parse HEAD` di checkout tempat ia di-build.
Jika checkout-nya sudah hilang, ID image dan tanggal build adalah satu-satunya penanda yang
tersisa.

### Port 8787 atau 8788 sudah terpakai

Hentikan proses yang memakai port (`ss -ltnp | grep 8787`) atau ubah sisi host dari mapping di
`docker-compose.yml`. Sisi container tetap 8787.

### Setup token saya hilang

Token dicetak saat startup. Baca lagi dari log container saat ini:

```bash
docker compose logs artex | grep -i "setup token"
```

Jika setup first-run sudah selesai, gunakan password konsol. Restart stack tidak mereset password
yang sudah ada.

### Image GHCR tidak bisa di-pull

`ghcr.io/baarai/artex:0.7.3` bisa di-pull tanpa kredensial GHCR. Error `denied` berarti tag salah
ketik atau mendahului publikasi pertama: set `ARTEX_IMAGE_TAG` ke tag yang sudah terbit (`0.7.3`
atau `latest`), atau gunakan build dari checkout di [Opsi 2](#opsi-2-docker-compose-manual).

## Update dan backup

Perbarui build dari checkout dengan `./update.sh`, atau setelah `git pull` bangun ulang image dengan
dua perintah `docker compose … build` dari [Opsi 2](#opsi-2-docker-compose-manual) (yang
`--profile build-only` juga membangun ulang image sandbox per tugas) lalu jalankan
`docker compose up -d`. Backup PostgreSQL, `./data` dan `./keys`: lihat
[Backups](README.md#backups). Dump database tanpa `keys/secret.key` tidak dapat memulihkan secret
yang terenkripsi.

## Mendapatkan bantuan

Buka issue instalasi dengan OS, setup Docker, metode instalasi, `docker compose ps`, error
persisnya dan 120 baris log terakhir. Hapus dulu setup token, password, API key dan data target.
Form issue menanyakan field-field itu.
