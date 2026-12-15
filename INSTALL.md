# Instalasi ARTEX

ARTEX bersifat self-hosted. Pengaturan yang didukung adalah Docker Compose, yang menjalankan ARTEX dan PostgreSQL
bersamaan. Anda membutuhkan API key LLM untuk eksplorasi, tetapi konsol dapat berjalan tanpanya dan Anda dapat
menambahkannya nanti melalui UI.

| Jalur | Kebutuhan | Pakai bila |
| --- | --- | --- |
| Skrip sekali klik | Docker dengan Compose v2, atau Go 1.26 dan Node 22 | Anda ingin skrip memilih Docker atau build lokal |
| Docker Compose | Docker Engine 24+ atau Docker Desktop, Compose v2, buildx | Anda ingin melihat dan mengontrol setiap langkah |
| Binary prebuilt atau build dari source | Go 1.26, Node 22, PostgreSQL yang sudah ada, Linux dijalankan sebagai root | Anda tidak dapat menjalankan Docker atau ingin binary tunggal |

## Persyaratan

- Docker Engine dengan plugin Compose v2 dan plugin buildx. Docker Desktop sudah mencakup keduanya.
  Build dari checkout akan berhenti pada `failed to parse platform` bila buildx tidak tersedia.
- Rootless Podman dapat digunakan sebagai container engine bila socket API-nya dapat diakses sebagai Unix socket.
  Runner selalu menghubungi `/var/run/docker.sock` di dalam container-nya, dan Compose melakukan mount sisi host
  dari `ARTEX_DOCKER_SOCK`; `install.sh` dan `update.sh` mencari socket rootless Podman
  (`podman info`), memvalidasinya, dan menuliskannya ke `.env`. Tetapkan `ARTEX_DOCKER_SOCK` sendiri untuk path engine lain.
  Jaringan task, batas cgroup, dan penerbitan port di bawah rootless Podman belum
  terverifikasi (#742), sehingga skrip tetap memberi peringatan alih-alih menyatakan dukungan penuh.
- PostgreSQL 16 dijalankan oleh file Compose. Binary lokal atau container mandiri membutuhkan
  database yang sudah ada.
- API key yang kompatibel dengan Anthropic atau OpenAI untuk eksplorasi. Kunci ini dapat ditetapkan di `.env` atau nanti di
  **System, LLM**.
- Port 8787 (konsol) dan 8788 (recording proxy) bebas di host.

## Opsi 1: skrip sekali klik, disarankan

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

Pilih **1) all-Docker**. Skrip membuat `.env`, menjalankan stack, dan mencetak URL. Skrip ini juga dapat
memasang Docker pada distribusi Linux yang didukung.

Buka <http://localhost:8787>. Pada kunjungan pertama, `/setup` meminta token setup sekali pakai yang dicetak
saat startup:

```bash
docker compose logs artex | grep "Setup token"
```

## Opsi 2: Docker Compose manual

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env            # set POSTGRES_PASSWORD, optionally an LLM key
# set ARTEX_RUNNER_TOKEN too: Compose refuses to start while it is empty
# (openssl rand -hex 32)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

Kedua perintah build tersebut sama-sama diperlukan: `artex-worker` dan `artex-egress-proxy` adalah layanan build-only
yang diinstansiasi runner per task, dan `docker compose up -d --build` biasa akan melewatkannya
(task pertama kemudian gagal dengan `No such image: artex-egress-proxy:local`, #900).

Buka <http://localhost:8787>, tempel token setup, lalu pilih kata sandi konsol.

Periksa stack:

```bash
docker compose ps
docker compose port artex 8787
curl -sS http://127.0.0.1:8787/api/health
```

`/api/health` membalas `{"ok":true}` tanpa sesi. `docker compose port` harus menampilkan
`127.0.0.1:8787`.

### Docker Desktop di Windows dan macOS

Docker Desktop menyajikan bind mount host dengan cara yang menggagalkan self-test isolasi agen, sehingga
container `artex` dapat restart berulang dengan `self-test failed`. Lapisi file named-volume berikut:

```bash
# From this checkout — the build-only sandbox images need an explicit build (#900):
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```

Gunakan pasangan `-f` yang sama untuk perintah berikutnya (`logs`, `up -d artex`, `down`). Docker Engine di dalam WSL2
dengan repositori di bawah `/mnt/c` memiliki masalah yang sama: gunakan overlay atau pindahkan checkout ke
filesystem native WSL2. Lihat bagian README
[Docker Desktop di Windows dan macOS](README.md#docker-desktop-on-windows-and-macos) untuk
migrasi direktori `keys` dan `data` yang sudah ada.

### Akses dari mesin lain

Konsol mengikat `127.0.0.1` secara default. Untuk mengaksesnya dari Windows saat ARTEX berjalan di WSL, dari
server jarak jauh, atau dari host lain, pertahankan binding loopback dan gunakan tunnel:

```bash
ssh -L 8787:127.0.0.1:8787 user@server
```

lalu buka <http://localhost:8787> di mesin Anda, atau ekspos secara sengaja:

```bash
# .env
ARTEX_BIND_ADDR=0.0.0.0
```

```bash
docker compose up -d artex
```

Hanya ekspos di belakang firewall atau reverse proxy. Token setup melindungi klaim pertama kali,
bukan konsol setelahnya.

## Jalur instalasi lain

- Binary prebuilt dan arsip rilis: lihat opsi 3 dan 5 di [Instalasi](README.md#installation).
- Build binary dari source: lihat opsi 4 di bagian yang sama.
- Image GHCR prebuilt: versi `0.7.1` dan yang lebih baru diterbitkan dan dapat di-pull secara anonim; lihat
  [Stack Compose dari image prebuilt](README.md#compose-stack-from-the-prebuilt-image).

## Pemecahan masalah

### `http://localhost:8787` tidak merespons

1. `docker compose ps` harus menampilkan `postgres` dan `artex` dalam keadaan running, bukan restarting.
2. `docker compose port artex 8787` harus menampilkan mapping. Jika tidak ada output, Anda menjalankan
   file Compose yang salah atau override menghapus port tersebut.
3. Jalankan `curl -sS http://127.0.0.1:8787/api/health` di host Docker. Jika mengembalikan `{"ok":true}`, ARTEX
   sudah berjalan dan masalahnya ada pada jaringan atau browser.
4. Baca log startup: `docker compose logs --tail=120 artex`. Jangan bagikan token setup.
5. Jika browser tidak berada di host Docker, lihat [Akses dari mesin lain](#access-from-another-machine).

### Container `artex` restart berulang

Cari `self-test failed` atau `crash` di log. Pada Docker Desktop, atau dengan Docker Engine di dalam
WSL2 pada `/mnt/c`, gunakan [overlay untuk Desktop](#docker-desktop-on-windows-and-macos). Pada Linux native,
periksa bahwa `./data`, `./keys`, dan `./skills` berada pada filesystem yang menerapkan kepemilikan POSIX, bukan
mount Windows atau 9p.

### SELinux menolak akses ke `./data`, `./keys`, atau `./skills`

Pada Fedora, RHEL, Rocky, atau Alma dengan SELinux enforcing, bind mount membutuhkan label. Lapisi
overlay opt-in, yang menerapkan label privat `:Z` sehingga hanya container ARTEX yang dapat membaca kunci:

```bash
docker compose -f docker-compose.yml -f docker-compose.selinux.yml up -d
```

Jangan tambahkan `:z` ke file dasar: label bersama memungkinkan container lain di host membaca
kunci enkripsi.

### `docker buildx version` gagal

Pasang plugin buildx:

- Debian/Ubuntu: `sudo apt-get install docker-buildx-plugin`
- Fedora: `sudo dnf install docker-buildx-plugin`
- macOS dengan Colima: `brew install docker-buildx`

### Build lokal berhenti dengan `agent isolation self-test failed`

Binary yang dijalankan di luar Docker (`./install.sh` opsi 2, `./start.sh`, `./artex`) menjalankan proses agen
sebagai executor tanpa privilege (uid 10001), dan startup bersifat fail-closed bila isolasi
tersebut tidak dapat diperiksa:

- `the server is not root` atau `the privilege drop is off`: jalankan ARTEX sebagai root, misalnya
  `sudo ./start.sh`.
- `the probe did not run through the Bash shim: exit status 126 ... Permission denied`: direktori kunci adalah direktori binary `artex`, yang dibuat server menjadi 0700, sehingga executor
  tidak dapat menjalankan binary tersebut. Build dari checkout ini secara default menggunakan `keys/` di samping binary. Dengan
  build yang lebih lama, jalankan dengan `ARTEX_JWT_KEY_DIR="$PWD/keys"`, setelah memindahkan `jwt.key` dan
  `secret.key` yang sudah ada ke `keys/` (tanpa `secret.key`, secret yang tersimpan tidak dapat didekripsi), dan
  jalankan `chmod 755` pada direktori binary satu kali.

### `fork/exec /usr/bin/bash: no such file or directory`

Tool Bash agen memulai `bash` sebelum menjalankan perintah Anda, sehingga perintah Anda tidak pernah berjalan. Ini adalah
masalah host atau image, bukan kesalahan perintah. Di dalam container atau di host:

```bash
ls -l /usr/bin/bash /bin/bash /bin/sh
file /usr/bin/bash
ldd /usr/bin/bash
```

Pasang bash bila belum ada (`apt-get install -y bash` di Debian/Ubuntu, `apk add bash` di Alpine).
Jika hanya `/bin/bash` yang ada, buat path yang diharapkan dengan `ln -s /bin/bash /usr/bin/bash` sebagai root, atau
gunakan image Docker resmi, yang sudah mencakup bash. Restart ARTEX setelah perbaikan.

### Bagian kanan atas menampilkan `dev`

`dev` berarti build tidak membawa version stamp, bukan branch yang berbeda. Checkout yang dibangun melalui
`install.sh` atau `update.sh` pada main saat ini menetapkan `ARTEX_VERSION` dari `git describe` dan
`ARTEX_REVISION` dari `git rev-parse HEAD`. Untuk mengidentifikasi build lokal yang lebih lama, jalankan `git describe
--tags --always --dirty` atau `git rev-parse HEAD` di checkout tempat build tersebut dibuat. Jika checkout
sudah tidak ada, image ID dan tanggal build adalah satu-satunya identifier yang tersisa.

### Port 8787 atau 8788 sudah teralokasi

Hentikan proses yang menggunakan port tersebut (`ss -ltnp | grep 8787`) atau ubah sisi host dari mapping di
`docker-compose.yml`. Sisi container tetap 8787.

### Token setup hilang

Token dicetak saat startup. Baca kembali dari log container saat ini:

```bash
docker compose logs artex | grep -i "setup token"
```

Jika setup pertama kali sudah selesai, gunakan kata sandi konsol sebagai gantinya. Restart stack
tidak akan mengatur ulang kata sandi yang sudah ada.

### Image GHCR tidak dapat di-pull

`ghcr.io/baarai/artex:0.7.1` dapat di-pull tanpa kredensial GHCR. Error `denied` berarti tag
salah eja atau berasal dari sebelum publikasi pertama: tetapkan `ARTEX_IMAGE_TAG` ke tag yang sudah diterbitkan (`0.7.1` atau
`latest`), atau gunakan build checkout di [Opsi 2](#option-2-docker-compose-manual).

## Pembaruan dan pencadangan

Perbarui build checkout dengan `./update.sh`, atau setelah `git pull` bangun kembali image dengan dua
perintah `docker compose … build` dari [Opsi 2](#option-2-docker-compose-manual) (perintah dengan
`--profile build-only` juga membangun ulang image sandbox per task) lalu jalankan `docker compose up -d`.
Cadangkan PostgreSQL, `./data`, dan `./keys`: lihat [Pencadangan](README.md#backups). Dump
database tanpa `keys/secret.key` tidak dapat memulihkan secret terenkripsi.

## Mendapatkan bantuan

Buka issue instalasi dengan OS Anda, pengaturan Docker, metode instalasi, `docker compose ps`,
error yang persis, dan 120 baris log terakhir. Hapus token setup, kata sandi, API key, dan data target
terlebih dahulu. Formulir issue meminta bidang-bidang tersebut.
