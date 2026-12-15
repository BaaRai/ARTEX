# Wordlist ffuf bawaan ARTEX

Wordlist kecil yang dikurasi dan mengutamakan penggunaan offline, sehingga
`ffuf` dapat berjalan langsung di setiap deployment (Docker image, release zip,
checkout lokal) tanpa perlu mengunduh SecLists saat runtime.

| File | Penggunaan | Path image | Path checkout |
|---|---|---|---|
| `common.txt` | penemuan konten web (`/FUZZ`) | `/opt/wordlists/common.txt` | `./wordlists/common.txt` |
| `api.txt` | segmen path API (`/api/FUZZ`) | `/opt/wordlists/api.txt` | `./wordlists/api.txt` |
| `subdomains.txt` | fuzzing vhost (`Host: FUZZ.target`) | `/opt/wordlists/subdomains.txt` | `./wordlists/subdomains.txt` |
| `params.txt` | nama parameter (`?FUZZ=test`) | `/opt/wordlists/params.txt` | `./wordlists/params.txt` |

`WORDLISTS_DIR` / `FFUF_WORDLISTS_DIR` menunjuk ke `/opt/wordlists` di dalam image.
Saat dijalankan secara lokal (tanpa Docker), berkas yang sama berada di `./wordlists/`.

## Ukuran image dan lisensi

4 wordlist bawaan dikurasi sendiri untuk ARTEX (bukan berkas pihak ketiga yang
didistribusikan ulang) dan dilisensikan di bawah **AGPL-3.0** (sama seperti ARTEX):

| File | Entri | Ukuran (bytes) | Lisensi | Sumber |
|---|---:|---:|---|---|
| `common.txt` | 391 | 3,091 | AGPL-3.0 | kurasi ARTEX |
| `api.txt` | 964 | 10,121 | AGPL-3.0 | kurasi ARTEX |
| `subdomains.txt` | 453 | 3,160 | AGPL-3.0 | kurasi ARTEX |
| `params.txt` | 949 | 9,641 | AGPL-3.0 | kurasi ARTEX |
| **Subtotal wordlist** | **2,757** | **26,013** | | |

Berkas daftar hanya berisi entri, tanpa header komentar: ffuf membaca setiap
baris, termasuk baris `#`, sebagai kata yang akan dicoba.

`Dockerfile` (`COPY wordlists/ /opt/wordlists/`) juga menyalin `fetch-seclists.sh`
(~17 KB, AGPL-3.0) dan `README.md` ini (~7 KB, AGPL-3.0); `.dockerignore`
mengecualikan `.cache/`, `upstream/`, dan `seclists/`. Total yang ditambahkan ke
Docker image adalah **~50 KB** (26,013 bytes wordlist).

### Lisensi upstream sesuai permintaan (`fetch-seclists.sh`)

Tidak ada daftar komunitas upstream yang disertakan dalam repository, release
zip, atau Docker image; `fetch-seclists.sh` mengunduhnya sesuai permintaan ke
ruang scratch yang diabaikan git dan dikecualikan oleh `.dockerignore`:

| Upstream | Lisensi |
|---|---|
| `danielmiessler/SecLists` | MIT |
| `chrislockard/api_wordlist` | MIT |
| `n0kovo/n0kovo_subdomains` | GPL-3.0 |
| Assetnote (`wordlists-cdn.assetnote.io`) | Apache-2.0 (`commonspeak2-wordlists` / wordlist publik Assetnote) |
| `six2dez/OneListForAll` | Tidak ada berkas lisensi di upstream |
| `jhaddix` gists | Tidak ada header lisensi di upstream |

## Contoh penggunaan cepat

```bash
# 1. content discovery (fast default: first 200 lines for a deadline-safe pass)
head -n 200 /opt/wordlists/common.txt > /tmp/common-fast.txt
ffuf -u https://target/FUZZ -w /tmp/common-fast.txt \
  -mc 200,301,302,307,308,401,403 -fc 404 \
  -rate 50 -t 20 -of json -o ffuf.json

# 2. full curated run
ffuf -u https://target/FUZZ -w /opt/wordlists/common.txt \
  -mc 200,301,302,307,308,401,403 \
  -rate 50 -t 20 -of json -o ffuf.json

# 3. API surface
ffuf -u https://target/api/FUZZ -w /opt/wordlists/api.txt \
  -mc 200,201,301,302,401,403 -e .json \
  -rate 50 -t 20 -of json -o ffuf-api.json

# 4. vhost / subdomain
ffuf -u http://target -H "Host: FUZZ.target" -w /opt/wordlists/subdomains.txt \
  -mc 200,301,302 -rate 50 -t 20 -of json -o ffuf-vhost.json

# 5. parameter discovery
ffuf -u "https://target/page?FUZZ=test" -w /opt/wordlists/params.txt \
  -mc 200 -rate 50 -t 20 -of json -o ffuf-param.json
```

Selalu gunakan `ingest_scan_output` (`ffuf-json`) untuk mengimpor hasil, bukan
menempelkan output mentah, dan patuhi profil noise tugas (`-rate`/`-t` flags
dari prompt).

## Tier komunitas sesuai permintaan (`fetch-seclists.sh`)

Berkas bawaan sengaja dibuat kecil. Untuk engagement yang lebih besar, ambil
set komunitas: SecLists, Assetnote, Jhaddix gists, OneListForAll, n0kovo,
chrislockard/api_wordlist, yang digabungkan per bucket dengan **unique check**
yang mempertahankan urutan:

```bash
./wordlists/fetch-seclists.sh --list    # inventory with sizes, no download
./wordlists/fetch-seclists.sh --check   # HEAD-check every URL, no download
./wordlists/fetch-seclists.sh --small   # fast tier, default (<1 MB)
./wordlists/fetch-seclists.sh --medium  # standard engagement tier (~55 MB)
./wordlists/fetch-seclists.sh --full    # deep tier (~400 MB: best-dns, 2m-subs, OLFA short, dir-list-big)
```

| Tier | Konten | API | DNS | Parameter |
|---|---|---|---|---|
| `--small` | seclists common + raft-small-dirs | seclists api-endpoints + api-seen-in-wild + mazen160 + apilist (objects/actions/paths/seen-in-wild) | seclists top-5k | burp-parameter-names |
| `--medium` | + raft-large-dirs/files, OLFA micro, Jhaddix content_discovery | + assetnote apiroutes (berkas bertanggal) | + top-20k, n0kovo-small, Jhaddix all | + assetnote parameters (berkas bertanggal) |
| `--full` | + dir-list-2.3-medium/big, OLFA short | - | + n0kovo medium/large/huge, best-dns 10M, 2m-subs, assetnote subdomains (berkas bertanggal) | - |

Output (ruang scratch, diabaikan git, dibuat ulang oleh script, tidak pernah di-commit):

- `wordlists/.cache/<tier>/<bucket>/*.txt`: unduhan mentah
- `wordlists/upstream/<bucket>.txt`: set hasil gabungan yang siap untuk ffuf (`content/api/dns/params.txt`)
- `wordlists/upstream/MANIFEST.txt`: tier, tanggal, revisi yang dipatok, url dan sha256 dari
  setiap sumber, serta hitungan in/unique/dupes-removed per bucket

### Sumber yang dipatok

Setiap sumber dari setiap tier diperiksa terhadap sha256 yang disimpan dalam
script, dan sumber tanpa hash yang dipatok akan ditolak. Dengan demikian, satu
run akan menghasilkan bytes yang sama, atau gagal dengan `checksum mismatch`;
data upstream tidak pernah berubah secara diam-diam.

- Sumber GitHub (SecLists, OneListForAll, n0kovo, chrislockard) dipatok ke satu commit.
- Kedua gist Jhaddix dipatok ke satu revisi gist.
- Feed `automated` Assetnote dipatok ke berkas CDN bertanggal (`2026_08_27`).
- Kedua berkas `manual` Assetnote (`best-dns-wordlist.txt`, `2m-subdomains.txt`) tidak
  memiliki versi di upstream. Jika upstream mengganti salah satunya, run akan gagal
  karena checksum-nya, bukan menggunakan konten baru; hal lain tidak terpengaruh.

Untuk beralih ke data upstream yang lebih baru, ubah revisi atau berkas dalam
script beserta hashnya (unduh berkasnya dan jalankan `sha256sum` padanya). Jika
berkas yang dipatok hilang dari upstream, run akan gagal dan menyebutkan berkas
mana yang hilang.

Semua hasil dibangun dalam direktori staging dan dipindahkan ke
`wordlists/upstream/` hanya setelah setiap unduhan, checksum, dan penggabungan
berhasil. Run yang gagal membiarkan set sebelumnya dan `MANIFEST.txt` tidak
berubah, sehingga keduanya selalu cocok.

```bash
ffuf -u https://target/FUZZ -w wordlists/upstream/content.txt -mc 200,301,302,401,403 -of json -o ffuf.json
```

### Kebijakan unique + case (mengapa hasil gabungan tetap benar untuk ffuf)

- **Unique, exact match, case-sensitive**: `Admin`, `ADMIN`, dan `admin`
  adalah tiga entri yang berbeda dan semuanya dipertahankan: target bersifat
  case-sensitive (`/Admin` dapat menjadi resource yang berbeda dari `/admin`),
  sehingga penggabungan **tidak pernah melakukan lowercase maupun case-fold
  pada bucket mana pun**.
- **Kemunculan pertama yang dipakai, urutan dipertahankan**: sumber yang
  diurutkan berdasarkan frekuensi (raft, assetnote, n0kovo) mempertahankan
  peringkatnya, sehingga hasil yang cocok muncul lebih awal; sumber berikutnya
  hanya mengisi celah (duplikatnya dilaporkan, tidak ditambahkan).
- Normalisasi terbatas pada stripping CRLF, trimming whitespace, penghapusan
  baris kosong dan komentar `#`. Setiap run mencetak per bucket
  `in / unique / dupes-removed (%)` beserta MANIFEST untuk audit.
