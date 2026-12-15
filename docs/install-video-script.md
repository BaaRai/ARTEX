# Naskah video instalasi

Audiens: pengguna yang pertama kali melakukan self-hosting, sudah memiliki Docker tetapi belum
pernah melihat ARTEX. Durasi: 75 sampai 90 detik. Format: 16:9, 1080p, terminal dan browser,
caption, voiceover tenang opsional. Perintah harus sesuai dengan [INSTALL.md](../INSTALL.md); jika
panduan berubah, perbarui naskah ini dalam pull request yang sama.

## Sebelum perekaman

- Gunakan terminal yang bersih, tema gelap, ukuran font 16 atau lebih besar, dan prompt
  netral seperti `~/artex-demo`.
- Gunakan password placeholder `change-me-please`. Jangan pernah menampilkan setup token,
  API key, cookie, atau data target asli. Ganti token dengan `SETUP-TOKEN` pada tahap
  pascaproduksi jika perlu.
- Pull base image terlebih dahulu agar build tidak mendominasi video.
- Jaga gerakan kursor tetap terencana. Potong waktu yang tidak perlu; jangan percepat teks
  yang harus dibaca penonton.

## Daftar shot

| Waktu | Visual | Teks di layar | Voiceover |
| --- | --- | --- | --- |
| 0:00 sampai 0:08 | Logo ARTEX dan screenshot konsol | Instal ARTEX dalam tiga perintah | ARTEX bersifat self-hosted dan diinstal dengan Docker Compose. |
| 0:08 sampai 0:20 | Kartu persyaratan | Docker Desktop atau Docker Engine, Compose v2, buildx. LLM key bersifat opsional pada saat instalasi. | Anda membutuhkan Docker dengan Compose v2 dan buildx. PostgreSQL termasuk dalam stack. |
| 0:20 sampai 0:38 | Terminal: clone, masuk, salin env | `git clone`, `cd ARTEX`, `cp .env.example .env` | Clone repositori dan buat file environment Anda. |
| 0:38 sampai 0:48 | Editor terbuka pada `.env`, kursor pada `POSTGRES_PASSWORD` | Atur `POSTGRES_PASSWORD` dan `ARTEX_RUNNER_TOKEN` | Atur password database dan runner token. Tambahkan LLM key di sini atau nanti di UI. |
| 0:48 sampai 1:05 | Terminal: compose build, compose up, compose ps | `docker compose build artex artex-runner`, `docker compose --profile build-only build artex-worker artex-egress-proxy`, `docker compose up -d`, `docker compose ps` | Build image stack. Perintah kedua membangun image sandbox yang dijalankan runner per task. Tiga container mulai berjalan: ARTEX, runner-nya, dan PostgreSQL. |
| 1:05 sampai 1:20 | Terminal: grep log, lalu browser di localhost:8787 | `docker compose logs artex \| grep "Setup token"` | Log mencetak setup token sekali pakai. Buka port localhost 8787 dan tempel token itu. |
| 1:20 sampai 1:28 | Layar setup browser, token palsu, form password | Setup sekali pakai, lalu pilih password konsol Anda | Pilih password konsol dan Anda sudah masuk. |
| 1:28 sampai 1:38 | Tiga kartu troubleshooting | Tidak bisa dibuka: periksa `docker compose port artex 8787`. Docker Desktop: tambahkan overlay desktop. Versi menunjukkan `dev`: jalankan `./update.sh`. | Jika localhost tidak merespons, periksa mapping port. Pada Docker Desktop, gunakan file overlay. |
| 1:38 sampai 1:45 | Kartu penutup | INSTALL.md, Discord | Panduan lengkap dan troubleshooting tersedia di INSTALL.md. Pertanyaan diajukan di Discord. |

## Perintah yang direkam

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env
# edit .env: POSTGRES_PASSWORD=change-me-please, ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose ps
docker compose logs artex | grep "Setup token"
# open http://localhost:8787
```

Alternatif Docker Desktop untuk kartu troubleshooting (setelah build di atas; overlay hanya
mengganti bind mount dengan named volume):

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```

## Gaya caption

- Perintah dalam monospace, satu per baris, tanpa pemotongan di tengah flag.
- Ucapkan "port localhost 8787" daripada membaca URL karakter per karakter.
- Gunakan "setup token sekali pakai", bukan "password", untuk token tersebut.
- Tanpa caption meme atau hype. Nadanya adalah demo setup yang singkat dan akurat.

## Yang tidak boleh ditampilkan

- Setup token, password database, API key, atau JWT yang asli.
- Nama target asli atau traffic yang tertangkap.
- Riwayat terminal atau shell prompt yang memuat username yang tidak ingin Anda publikasikan.
