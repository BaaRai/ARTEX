# egress-guard

Allowlist egress berbasis DNS untuk container ARTEX. Fungsinya memblokir data yang
keluar ke host sembarangan (misalnya PoC berbahaya yang mengirim kunci ke penyerang)
tanpa mengganggu penemuan aset: subdomain apa pun dari domain yang masuk scope
otomatis diizinkan begitu resolusinya selesai.

Bersifat opt-in dan khusus Linux. Komponen ini berupa file compose terpisah dan
membutuhkan `NET_ADMIN`; komponen ini mengubah firewall host, jadi baca bagian ini
sebelum mengaktifkannya.

## Cara kerja
1. ARTEX menggunakan `172.31.250.1` (dnsmasq dari layanan ini) sebagai DNS-nya. Kueri DNS ke
   server lain mana pun (dnsx, bbot, `dig @8.8.8.8`) dialihkan ke sini.
2. Nama yang cocok dengan sufiks di `lists/base-domains.txt` atau `lists/scope-domains.txt`
   akan ditambahkan IP hasil resolusinya ke ipset `artex_allow` (IP tersebut kedaluwarsa
   6 jam setelah kueri terakhir).
3. Di chain `DOCKER-USER`, koneksi keluar baru dari jaringan ARTEX hanya diizinkan bila
   tujuan berada di `artex_allow` atau di `lists/scope-cidrs.txt`. Semua koneksi lain
   dicatat (`ARTEX-EGRESS-*` di log kernel) dan, dalam mode `enforce`, ditolak.

## Mode (`EGRESS_MODE` di `.env`)
| Mode | Efek |
|---|---|
| `enforce` (**default bila daftar scope tersedia**) | allowlist secara aktif memblokir lalu lintas keluar di luar `scope-domains.txt` / `scope-cidrs.txt` / `base-domains.txt` |
| `monitor` (fallback hanya bila daftar scope kosong) | **hanya observasi**: mencatat peringatan yang mencolok dan tidak memblokir apa pun |
| `off` | tidak ada aturan firewall; hanya pengalihan DNS (mencatat peringatan yang mencolok) |

**`EGRESS_MODE=enforce` adalah default setiap kali `lists/scope-domains.txt` atau
`lists/scope-cidrs.txt` berisi setidaknya satu entri.** Biarkan `EGRESS_MODE` tidak terisi (atau
tetapkan `EGRESS_MODE=enforce` secara eksplisit) setelah daftar scope terisi; tetapkan
`EGRESS_MODE=monitor` hanya sementara saat kalibrasi. Dalam mode `enforce`,
penyiapan bersifat **fail-closed**: deny menyeluruh dipasang sebelum allowlist dibangun,
jadi bila penyiapan gagal, container ARTEX kehilangan konektivitas keluar (kecuali
DNS) hingga guard dimulai ulang dengan bersih.

## Operasi
- Engagement baru: ubah `lists/scope-domains.txt` dan `lists/scope-cidrs.txt` (atau
  buat daftar tersebut, lihat "Menurunkan daftar scope dari ARTEX"), lalu
  `docker compose -f docker-compose.yml -f docker-compose.egress.yml restart egress-guard`.
- Kalibrasi: `sudo egress-guard/report.sh` (atau berikan `"48 hours ago"`). Skrip ini
  mencantumkan koneksi yang ditandai dan nama hasil resolusi di luar allowlist.
- Aktifkan pemblokiran: tetapkan `EGRESS_MODE=enforce` di `.env` lalu jalankan lagi layanan ini.
- Menghentikan layanan menghapus aturan tersebut. Bila dnsmasq berhenti dengan
  sendirinya, aturan tetap berlaku (fail-closed).

## Menurunkan daftar scope dari ARTEX
`export-scope.sh` menulis `lists/scope-domains.txt` dan `lists/scope-cidrs.txt` dari
database ARTEX, bukan dibuat manual, sehingga overlay tidak dapat menyimpang dari scope
yang disetujui operator:

```bash
egress-guard/export-scope.sh            # every task that is not finished
egress-guard/export-scope.sh --tasks 12,15
docker compose -f docker-compose.yml -f docker-compose.egress.yml restart egress-guard
```

- **Sumber yang sama dengan sandbox egress proxy.** Ekspor menjalankan derivasi yang
  menjadi dasar pembuatan kebijakan `artex-egress-proxy` per tugas (lihat `docs/SANDBOX.md`):
  scope tugas yang disetujui operator (`approved_by_operator = true`), grant perusahaan
  yang dibekukan saat persetujuan, dan aturan allow operator untuk tugas yang diaktifkan.
  Baris yang ditambahkan agen, yang ditambahkan otomatis, dan yang diperluas hanya
  bersifat coverage dan tidak pernah diekspor.
- **Satu allowlist untuk semua tugas.** Overlay menyaring seluruh jaringan ARTEX, jadi
  daftar tersebut adalah gabungan dari semua tugas yang diekspor; overlay tidak dapat
  membedakan antar tugas seperti proxy per tugas. `base-domains.txt` tidak diubah.
- **Bersifat fail-closed.** Daftar hanya diganti bila seluruh ekspor berhasil
  (pembacaan database, setiap entri berhasil diurai, output lengkap); ekspor yang gagal atau
  malformed tidak mengubah salah satu file pun. Setiap file kemudian diganti dengan rename,
  satu per satu. Ekspor tanpa entri ditolak kecuali `--allow-empty` diberikan: dengan
  `EGRESS_MODE` tidak terisi, daftar scope kosong membuat guard kembali ke `monitor`.
  Tetapkan `EGRESS_MODE=enforce` secara eksplisit saat daftar dibuat.
- **Tidak langsung berlaku.** Guard membaca daftar saat startup. Jalankan ulang ekspor dan
  mulai ulang guard setelah scope disetujui atau dicabut, dan saat tugas dimulai atau
  selesai; restart juga menghapus IP yang diizinkan untuk domain yang dicabut.
- **Hanya IPv4.** Entri scope IPv6 dilaporkan dan dilewati (lihat Celah yang diketahui). Domain
  diizinkan untuk alamat hasil resolusi apa pun, termasuk alamat privat yang akan
  ditolak proxy.
- Skrip menjalankan `docker compose exec -T artex /app/artex -export-egress-guard-scope`.
  Berikan perintah lain setelah `--` untuk pemanggilan compose yang berbeda atau
  binary di luar container (dengan `ARTEX_PG_DSN` terisi). Perintah tersebut membuka
  database dengan cara yang sama seperti server, termasuk menerapkan schema dan migration,
  jadi binary tersebut harus memiliki versi yang sama dengan server yang sedang berjalan.

## Celah yang diketahui
- **IPv6 tidak disaring.** Allowlist hanya mendukung IPv4 (ipset `hash:ip`/`hash:net`).
  Jaga jaringan ARTEX tetap khusus IPv4 (jangan tetapkan `enable_ipv6` padanya). Dengan
  begitu, container tidak memiliki alamat IPv6 dan celah ini bersifat laten. Bila IPv6
  diaktifkan, tetapkan `ARTEX_SUBNET6` agar `enforce` memasang deny `ip6tables`
  untuknya; guard mencatat peringatan bila IPv6 dibiarkan tanpa saringan.
- **Lalu lintas ke host/gateway melewati saringan.** Lalu lintas dari container ke gateway
  melewati chain `INPUT` host, bukan `DOCKER-USER` (`FORWARD`), jadi proxy yang terikat
  pada IP gateway tetap dapat dijangkau. Jangan jalankan forward proxy di gateway, atau
  tetapkan `EGRESS_FILTER_GATEWAY=1` agar `enforce` menambahkan aturan `INPUT` yang membuang
  semua lalu lintas dari subnet ke gateway kecuali DNS (nonaktif secara default, karena
  aturan ini mengubah chain `INPUT` host).
- Eksfiltrasi melalui tujuan yang diizinkan (GitHub gist, server OAST, host dalam
  scope yang dikendalikan penyerang).
- Data yang disembunyikan dalam kueri DNS (lambat; terlihat di `logs/dnsmasq.log`).
- IP yang dipakai bersama oleh CDN: mengizinkan satu nama juga mengizinkan IP tersebut
  untuk situs lain pada IP yang sama.
