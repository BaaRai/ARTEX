<div align="center">

<img src="web/public/logo.svg" width="84" alt="Logo ARTEX" />

# ARTEX

**Pengujian penetrasi otonom yang menyimpan buktinya.**


Keamanan ofensif multi-agen self-hosted. Planner melakukan eksplorasi, worker menjalankan tool nyata,
dan setiap temuan tetap terikat pada aset dan traffic HTTP yang membuktikannya.

[![Rilis](https://badgen.net/github/release/BaaRai/ARTEX?label=release&color=6b34db)](https://github.com/BaaRai/ARTEX/releases)
[![Lisensi](https://img.shields.io/github/license/BaaRai/ARTEX?color=6b34db)](LICENSE)
[![X](web/public/x-badge.svg)](https://x.com/racem_m3lm)
[![CI](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/BaaRai/ARTEX?color=6b34db)](go.mod)
[![Discord](https://img.shields.io/badge/Discord-join%20the%20server-5865F2?logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh)

[Mulai cepat](#quick-start) · [Panduan instalasi](INSTALL.md) · [Tangkap layar](#screenshots) · [Cara kerja](#how-it-works) · [Instalasi](#installation) · [Konfigurasi](#configuration) · [Keamanan](SECURITY.md)

[![Bergabunglah dengan kami di Discord](https://img.shields.io/badge/JOIN%20US%20ON-DISCORD-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh) [![Ikuti saya di X](web/public/x-badge-big.svg)](https://x.com/racem_m3lm)

</div>

---

ARTEX adalah platform pengujian penetrasi self-hosted berbasis LLM. Ini bukan sekadar wrapper chat untuk
scanner: planner membagi tujuan menjadi intent, worker mengeksekusinya dengan tool nyata, dan
hasilnya ditulis kembali ke **dua graf yang terhubung**: satu untuk hal yang Anda ketahui tentang target, satu
untuk progres pengujian. Setiap temuan dapat menyertakan request dan response yang ditangkap yang
membenarkannya, dan setiap tindakan otonom melewati aturan scope, gerbang persetujuan, dan anggaran.

- **Ia mengeksplorasi, bukan mengobrol.** Dekomposisi tujuan, pengiriman intent, eksekusi worker, dan
  write-back membentuk loop tertutup yang terus maju sampai tujuan terbukti.
- **Dua graf, satu jejak audit.** Graf aset bersama menunjukkan *apa yang ada*; graf eksplorasi
  per tugas menunjukkan *apa yang dicoba, apa hasilnya, dan mengapa*. Anchor menghubungkan keduanya.
- **Temuan dengan bukti.** Proxy MITM perekam dan ekstensi browser menangkap traffic nyata;
  temuan, kutipan bukti, dan pengujian ulang terikat pada request/response yang tepat.
- **Otonomi dengan rem.** Persetujuan human-in-the-loop, aturan awalan argv, gerbang scope/deny,
  anggaran token dan turn, target noise governor, dan pembingkaian prompt injection pada output tool.
- **Self-hosted dan agnostik model.** Satu binary Go dengan UI Next.js yang tertanam, PostgreSQL,
  endpoint milik Anda sendiri yang kompatibel dengan Anthropic/OpenAI, atau Ollama lokal.

---

> **Baru pertama kali memasang ARTEX?** [INSTALL.md](INSTALL.md) berisi penyiapan Docker dengan tiga perintah,
> login pertama dengan token setup, dan perbaikan untuk error instalasi yang paling umum.

## Mulai cepat

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env            # set POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN (and optionally an LLM key)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d            # starts PostgreSQL, the panel and the runner
```

Image `artex-worker` dan `artex-egress-proxy` adalah layanan build-only: runner
menjalankannya per tugas dari socket Docker, dan `docker compose up -d --build` biasa
tidak membangunnya, jadi tugas pertama pada instalasi baru akan gagal dengan
`No such image: artex-egress-proxy:local` (#900).

Buka **http://localhost:8787**. Pada kunjungan pertama, `/setup` akan meminta token setup satu kali
yang dicetak saat startup:

```bash
docker compose logs artex | grep "Setup token"
```

> **Di Docker Desktop untuk Windows atau macOS**, tambahkan overlay Desktop agar isolasi agen tetap berlaku:
> jalankan dua perintah build di atas, lalu mulai dengan
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d`. Tanpanya,
> container `artex` akan crash-loop pada self-test isolasi. Lihat
> [Docker Desktop di Windows dan macOS](#docker-desktop-on-windows-and-macos).

> Image rilis multi-arch (`linux/amd64`, `linux/arm64`) diterbitkan ke GitHub Container
> Registry di `ghcr.io/baarai/artex`; versi `0.7.1` dan setelahnya dapat ditarik secara anonim. Untuk menarik
> image yang sudah dibangun sebelumnya dan semua jalur instalasi lain (script, binary, source, arsip rilis),
> lihat [Instalasi](#installation).

---

## Worker multi-provider

Di **System → LLM**, konfigurasikan profil yang ingin Anda gunakan. Di **System → Settings**,
tetapkan jumlah worker konkuren ke minimal **2** sebelum memulai tugas (jumlah ini
berlaku untuk tugas yang dimulai setelahnya). Di **System → Agents → Worker**, biarkan
model tetap mengikuti tugas; model Worker yang ditetapkan lebih diutamakan daripada rotasi.

Saat membuat tugas, pilih kedua profil di **LLM config chain**, atur urutannya,
dan aktifkan **Enable multi-LLM worker rotation**. Untuk tugas yang sudah ada, buka
kontrol konfigurasi LLM-nya, ubah switch atau urutan profil, lalu simpan.

Rotasi menetapkan intent worker yang berurutan A, B, A, B, tanpa memandang urutan
penyelesaian. Intent yang berbeda dapat berjalan bersamaan pada provider yang berbeda; setiap intent
tetap menggunakan provider yang dipilihnya kecuali terjadi failover. Planner dan peran lain yang tidak terikat
terus menggunakan profil tugas saat ini. Menonaktifkan rotasi memulihkan failover berurutan di tingkat tugas.
Provider yang dikecualikan akan dilewati, jadi intent yang terikat pada
profil yang sudah habis akan kembali ke profil tugas saat ini daripada mencobanya lagi;
rotasi terus memutar seluruh daftar dan tidak menyeimbangkan ulang di sekitar provider yang mati.
Menyimpan chain mereset status kegagalan mereka. Perubahan tidak mengganggu panggilan
yang sedang berjalan. Cursor rotasi mulai kembali setelah server restart, dan menyimpan chain
tidak meresetnya; urutan profil dan switch tetap tersimpan.

API pembuatan tugas dan `PUT /api/tasks/{id}/llm` menerima `llm_rotate: true` bersama
`llm_profile_ids` yang berurutan. Jika `llm_rotate` tidak disertakan pada update, nilainya tetap dipertahankan.

## Tangkap layar

| Tugas | Temuan |
| :---: | :---: |
| ![Tugas](screenshots/tasks.png) | ![Temuan](screenshots/findings.png) |

| Eksekusi tugas: sesi dan panggilan tool | Graf eksplorasi |
| :---: | :---: |
| ![Eksekusi](screenshots/sessions.png) | ![Graf eksplorasi](screenshots/graph.png) |

| Graf cakupan aset | Perekaman traffic |
| :---: | :---: |
| ![Graf cakupan aset](screenshots/assets_test.png) | ![Traffic](screenshots/traffic.png) |

| Chat human-in-the-loop | Persetujuan intersepsi |
| :---: | :---: |
| ![Chat](screenshots/chat.png) | ![Intersepsi](screenshots/intercept.png) |

<details>
<summary>Lebih banyak tangkap layar (aset, agen, LLM, log)</summary>

| Aset | Manajemen agen |
| :---: | :---: |
| ![Aset](screenshots/assets.png) | ![Agen](screenshots/agents.png) |

| Konfigurasi LLM | Log backend |
| :---: | :---: |
| ![LLM](screenshots/llm.png) | ![Log](screenshots/logs.png) |

</details>

---

## Cara kerjanya

### Arsitektur graf ganda: graf eksplorasi + graf aset

ARTEX memisahkan *apa saja tujuannya* dari *sejauh mana pengujian telah berjalan* ke dalam dua graf
independen yang dihubungkan oleh anchor:

- **Graf aset (dipakai bersama antar task).** Satu sumber kebenaran untuk `root_domain / subdomain / ip /
  service / app / endpoint`, yang dimiliki oleh perusahaan. Hubungan parent-child dan kunci deduplikasi
  dihitung oleh program; agen hanya mengirimkan observasi mentah.
- **Graf eksplorasi (per task).** Penalaran dan progres task: node `goal / intent / fact /
  finding / hint` yang dihubungkan oleh edge `spawns / derived_from / yields / proves` menjadi rantai
  lineage.
- **Anchor menghubungkan keduanya.** `exploration_anchors(node_id, asset_id)` mengikat intent, fact, dan finding
  ke aset konkret: aset mana yang disentuh oleh suatu arah, dan intent mana yang menguji suatu aset
  tertentu. Ini juga mendukung **cakupan pengujian aset** dan graf cakupan.

```mermaid
flowchart LR
  subgraph EG["Exploration graph (per-task · advance chain)"]
    direction TB
    G["goal"]
    I1["intent A"]
    F1["fact"]
    I2["intent B"]
    FD["finding (vulnerability)"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["Asset graph (globally shared · source of truth)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

**Planner** membaca graf eksplorasi, menilai tujuan, dan hanya mengirimkan intent bila ada
arah yang belum tercakup; seorang **worker** mengklaim satu intent, menjalankannya, menuliskan
aset/fact/finding kembali ke kedua graf, lalu berhenti.

### Loop engine

Engine bersifat event-driven: setiap perubahan graf membangunkan planner, worker mengklaim dan menjalankan intent,
write-back memicu ronde berikutnya, sampai `prove_goal` menutup task.

```mermaid
sequenceDiagram
  autonumber
  participant EV as graph-change debounce
  participant P as planner
  participant FR as frontier intent queue
  participant W as worker
  participant PX as recording proxy
  participant DB as dual graphs + activity

  EV-->>P: wake up
  P->>DB: read situation (graph_overview prefetch + coverage/scope)
  P->>FR: dispatch 0..N intents (with asset_ids)
  Note over P,FR: most wake-ups dispatch 0 (no new direction means done)
  W->>FR: claimNext claims one intent
  W->>DB: fetch the raw assets of the intent's asset_ids
  W->>PX: real tool execution (Kali / Bash / HTTP)
  PX-->>W: response (fully traced + CA verified)
  W->>DB: write back fact / asset / finding + per-step activity
  DB-->>EV: graph change
  EV-->>P: wake again (closed loop)
```

### Rantai serangan yang persisten, memori worker bersama

Rantai serangan nyata terdiri dari banyak langkah dan berurutan (menemukan injeksi → mendapatkan kredensial → bergerak
lateral). Planner menyimpan **todolist yang dipertahankan per task lintas wake-up**: ia mencatat
rantai tersebut sekali, lalu hanya mengirimkan langkah berikutnya bila prasyaratnya dipenuhi oleh fact.

Worker juga dapat **mencari trace eksekusi satu sama lain** (`search_all_worker_traces`,
`list_worker_traces`, `get_worker_trace`). Observasi yang tidak pernah menjadi fact formal (pesan error,
cuplikan respons, parameter tersembunyi) tetap dapat dipakai kembali oleh worker berikutnya, sementara setiap
worker tetap terbatas pada intent yang diklaimnya.

---

## Fitur

### Bukti, bukan log chat

- **Recording MITM proxy** (`:8788`) dengan CA yang dibuat sendiri: setiap panggilan tool Bash/HTTP ditelusuri, dan
  bukti request/response dapat diikat ke suatu finding. Dalam mode sandbox, traffic HTTP(S)
  yang diproksi oleh worker juga direkam: egress proxy task memeriksa setiap request terhadap scope task, lalu
  meneruskannya ke recording proxy ([docs/SANDBOX.md](docs/SANDBOX.md#traffic-capture-of-worker-commands)).
- **Ekstensi browser** (`extension/`) untuk target yang memerlukan autentikasi: masuk sekali (termasuk captcha, OTP email,
  2FA), tangkap sesi tersebut, dan request/response masuk ke traffic store yang sama.

  <details>
  <summary>Menggunakan ekstensi penangkapan traffic</summary>

  - Muat ekstensi unpacked dari `extension/` (Chrome/Edge: Developer Mode → Load unpacked);
  - Di popup, atur URL dan token ARTEX Anda, lalu tekan **Start capture** pada tab yang sedang
    Anda jelajahi;
  - Gunakan situs seperti biasa; request/response teks dikirim dalam batch ke `POST /api/traffic/ingest`
    (terautentikasi). Body biner (gambar, font) dilewati, body dipotong pada 256 KiB,
    batch dibatasi maksimal 50 entri;
  - Tekan **Stop** bila selesai. Semua data tetap berada di traffic store lokal Anda.

  </details>
- **Browser bersama opsional dengan tampilan langsung dan pengambilalihan** (Function → Browser): nonaktif secara default
  (setiap run agen meluncurkan browser headless privatnya sendiri). Aktifkan dengan `-shared-browser` atau
  `ARTEX_SHARED_BROWSER=true` untuk melihat browser secara langsung dan melakukan intervensi pada CAPTCHA, kode email/SMS, 2FA,
  atau login. Tidak ada flag stealth anti-bot yang diterapkan (`AutomationControlled` atau penulisan ulang
  user-agent `HeadlessChrome`): bila tantangan verifikasi manusia muncul, tool tindakan ditolak dan agen menyerahkan
  kendali melalui `ask_operator`; tekan **Take over**, selesaikan di tampilan tersebut, dan **Hand back** agar agen
  melanjutkan di tab yang sama (lock operator yang idle atau penahanan `ask_operator` kedaluwarsa otomatis setelah
  `-shared-browser-lock-timeout` / `ARTEX_SHARED_BROWSER_LOCK_TIMEOUT`, default `15m`). Profil
  diisolasi per task atau sesi chat di bawah `<data>/browser-profiles/<scope>`, CDP diisolasi melalui
  `--remote-debugging-pipe` (Unix) di balik server proxy yang terautentikasi token per run sehingga agen `Bash`
  tidak dapat menggerakkan Chromium secara langsung, dan penangkapan traffic hanya memercayai pin SPKI CA perekaman ARTEX
  alih-alih menonaktifkan verifikasi sertifikat. Risiko residu: karena Playwright MCP berjalan di bawah
  UID executor yang sama dengan `Bash` agen, token per run di argv `--cdp-endpoint` milik Playwright MCP dapat dibaca
  oleh proses agen dengan UID yang sama selama run aktif; token dicabut segera setelah run
  berakhir, Chromium tidak mengikat port TCP apa pun di Unix, dan server CDP proxy menegakkan penahanan operator dan
  lease aktif pada setiap request HTTP dan pesan WebSocket sehingga pengambilalihan operator tidak dapat dilewati.
  Keterbatasan yang diketahui: di Linux, browser bersama, seperti Playwright MCP dan `playwright-cli`, menjalankan
  Chromium dengan `--no-sandbox`. Image tidak memiliki helper sandbox setuid (bit setuid dihilangkan dan
  panel berjalan dengan `no-new-privileges`), dan profil seccomp default Docker tidak memberikan user namespace
  kepada executor. Eksploit renderer karena itu hanya dibatasi oleh container dan uid executor,
  yang dapat membaca transkrip dan workspace setiap task: buka hanya halaman yang siap Anda paparkan
  kepadanya, dan jaga image tetap mutakhir terhadap rilis keamanan Chromium.
- **Finding terverifikasi**: finding membawa level POE, status verifikasi, dan catatan; suatu finding hanya
  berstatus `verified` bila proof/response yang terikat dan kutipan bukti verbatim mendukungnya. Body Gzip/deflate
  didekode sebelum pemeriksaan kutipan. Tabel finding mendukung pembaruan status secara massal, dan
  laporan serta ekspor menampilkan kekuatan proof setiap finding di samping statusnya.
- **Replay traffic**: buka pertukaran yang ditangkap dan putar ulang request yang direkam (method, URL,
  header, dan body yang disimpan) dari detail traffic; replay tetap nonaktif selama hanya pratinjau body
  yang dimuat.
- **Loop retest kerentanan**: agen `retester` khusus menjalankan ulang suatu finding dengan versi/kondisi tetap opsional,
  mencatat `Still reproducible / Fixed / Cannot confirm`, dan dapat memindahkan
  finding ke `Fixed` secara otomatis. Bukti asli dan laporan dipertahankan.
- **Laporan dan ekspor**: finding, bukti, dan arsip task, dengan snapshot traffic yang tetap terenkripsi
  saat disimpan.

### Kontrol tanpa memperlambat

- **Gerbang intersep**: setiap panggilan tool dapat memerlukan persetujuan manusia, dengan aturan berdasarkan `string`,
  `regex`, atau **prefiks argv**. Aturan argv adalah array JSON berisi 1 sampai 8 token (Bash saja, misalnya
  `["git","push"]`); aturan ini hanya cocok dengan satu perintah sederhana yang prefiks hasil parsingnya sama
  persis dengan pola. Pipe, daftar, redireksi, penetapan prefiks, subshell, job background,
  program pembungkus, dan substitusi perintah/parameter tidak cocok; flag diabaikan secara
  konstruksi (`["git","push"]` mencakup `git push --force`, tetapi `git -C /repo push` tidak cocok
  dengan apa pun). Setiap persetujuan mencatat siapa yang memutuskan: `human`, `rule`, `model`, `system`, atau `turbo`.
- **Gerbang scope dan target**: baris scope menentukan penyebut cakupan; aset di luar
  scope yang dinyatakan tidak dieksplorasi. Gerbang target (aktif secara default untuk task dengan perusahaan terkait
  atau aturan aset, nonaktif bila tidak; diatur saat pembuatan atau dari ringkasan task) dapat menolak
  target yang dinyatakan yang belum disetujui. Gerbang ini mengatur target yang dinyatakan oleh panggilan tool, bukan
  soket milik worker sandbox, yang diputuskan oleh daftar egress sandbox. Setiap perubahan dicatat dalam
  riwayat aktivitas task beserta operator, alamat klien, dan pengaturan sebelumnya dan baru.
- **Mode Turbo**: sakelar per task, nonaktif secara default, diatur saat pembuatan atau dari ringkasan task.
  Selama aktif, request persetujuan dari task tersebut (persetujuan target dan persetujuan intersep)
  diterima otomatis alih-alih menunggu operator. Setiap request melewati keputusan
  yang diambil oleh klik operator dan dicatat dengan `decided_by: turbo`; persetujuan target menetapkan
  alamat untuk task, seperti klik, dan tidak membuat aturan maupun pengecualian. Turbo bukanlah
  sakelar gerbang target: gerbang tetap aktif, target atau panggilan yang ditolak aturan block atau deny tetap
  ditolak, dan egress sandbox, pengecualian platform, serta setiap kontrol jaringan lain tidak berubah.
  Dua jenis request tetap menunggu operator: persetujuan atas perintah yang cocok dengan aturan deny atau mungkin cocok
  (permintaan tetap berlaku untuk aturan deny, atau mengungguli aturan tersebut), dan persetujuan bawaan
  atas perubahan persisten (tool custom, server MCP, skill).
  Mematikan Turbo menghentikan keputusan otomatis berikutnya; keputusan yang telah dicatat dan penetapannya tetap
  berlaku sampai dicabut. Setiap perubahan sakelar dicatat dalam riwayat aktivitas task seperti perubahan gerbang.
- **Anggaran**: `ARTEX_TASK_BUDGET_TOKENS` / `ARTEX_TASK_BUDGET_TURNS` membatasi satu task keseluruhan (planner dan
  worker); `ARTEX_INTENT_BUDGET_TOKENS` / `ARTEX_INTENT_BUDGET_TURNS` membatasi satu run worker. Di dekat
  batas, task memasuki wrap-up paksa; worker tidak dimulai bila anggaran yang tersisa tidak dapat
  menutupinya. Ronde planner normal hanya dimulai bila anggaran yang tersisa mencakup estimasi planner
  dan worker berikutnya; setelah anggaran task plus cadangan, penilaian tujuan akhir
  dilewati, sehingga task yang melebihi anggaran tidak dapat membelanjakan lebih banyak. Pengeluaran yang sudah ada di `llm_usage` dipulihkan
  setelah restart. Task yang sudah berada di dalam cadangan wrap-up hanya memiliki cadangan tersebut yang tersisa, sehingga run yang dihidupkan kembali melakukan wrap-up alih-alih memulai
  worker lain. Estimasi biaya per worker dimulai lagi dari default (50,000 token dan
  10 turn) sampai worker selesai dalam proses ini.
- **Pengatur noise**: `ARTEX_NOISE_PROFILE=quiet|balanced|aggressive` mengatur tempo request yang dikirim ARTEX ke
  target (rate per host, burst, batas in-flight, jitter, backoff pada 429/503, caching GET jangka pendek).
  Dengan profil yang diatur, agen juga menerima flag low-and-slow untuk scanner yang terpasang.
- **Batas output tidak tepercaya (aktif secara default)**: hasil tool dibingkai di antara
  marker yang ditandai nonce sehingga model memperlakukannya sebagai data, bukan instruksi. Nonaktifkan dengan
  `ARTEX_UNTRUSTED_BOUNDARY=0`.

### Aset dan cakupan

- **Ledger cakupan dan graf cakupan force-directed**: aset dalam scope disorot sebagai telah diuji
  atau belum diuji, dengan intent, fact, dan finding terkait per node.
- **Graf aset berbasis perusahaan**: dipakai bersama antar task, dideduplikasi oleh program, dengan
  containment domain → subdomain → service → endpoint.
- **Sinkronisasi ScopeSentry**: tarik data aset dari instance
  [ScopeSentry](https://github.com/Autumn-27/ScopeSentry) berdasarkan project atau task, digabungkan berdasarkan
  scope perusahaan ke dalam graf aset untuk dieksplorasi agen.

  <details>
  <summary>Menyinkronkan dari ScopeSentry</summary>

  - Pada halaman **Asset Sync**, masukkan alamat dan API key ScopeSentry;
  - Pilih target dan jenis aset berdasarkan **project** atau **task** (domain / subdomain / IP /
    port / situs / endpoint…);
  - Impor: baris digabungkan berdasarkan scope aset perusahaan dan menjadi bagian dari graf aset.

  </details>
- **Kategori task, template, relasi, dan arsip** untuk engagement yang dapat diulang.

### Platform

- **Profil LLM dengan failover**: Anthropic, OpenAI, relay yang kompatibel dengan OpenAI, dan Ollama tanpa kunci;
  beberapa profil per task dengan failover otomatis.
- **Akuntansi token**: penggunaan per task dan per sesi, baca/tulis cache, dan tampilan catatan LLM
  untuk setiap panggilan.
- **Server MCP, skill, memori, dan workspace**: perluas agen dengan tool remote dan materi
  prompt/playbook yang dapat dipakai kembali.
- **Analisis statis Ghidra opsional**: sidecar self-hosted memberi agen tool `ghidra_*` untuk
  mendekompilasi fungsi, mengekstrak string, dan memeringkat permukaan serangan pada binary native; lihat
  [`docs/ghidra.md`](docs/ghidra.md).
- **Pencarian web**: tool pencarian agen menggunakan backend Brave, Tavily, atau Keenable yang opt-in,
  dikonfigurasi di **System → Settings** dengan kunci yang terenkripsi saat disimpan; pencarian juga dapat melakukan egress
  melalui proxy-nya sendiri.
- **Satu binary**: UI Next.js disematkan dengan `go:embed`; PostgreSQL adalah satu-satunya dependensi eksternal.

---

## Instalasi

> Membutuhkan **PostgreSQL**; eksplorasi membutuhkan **LLM** (`ANTHROPIC_API_KEY` atau
> `OPENAI_API_KEY`, juga dapat dikonfigurasi di UI).

### Opsi 1: skrip instal satu klik (disarankan)

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

Skrip ini mendeteksi atau menginstal Docker, lalu menawarkan **① all-Docker** (menulis `.env`, membangun
panel, runner dan sandbox images, memulai stack) atau **② build dan jalankan secara lokal** (menghasilkan
`config.json`, membangun biner tertanam, memulainya).

Buka **http://localhost:8787**; `/setup` meminta token setup sekali pakai yang dicetak saat startup
(`docker compose logs artex | grep "Setup token"`).

UI mendengarkan di `127.0.0.1` secara default. Untuk mengaksesnya dari mesin lain (atau dari Windows saat
ARTEX berjalan di dalam WSL), setel `ARTEX_BIND_ADDR=0.0.0.0` di `.env` (token setup tetap melindungi
klaim pertama kali), atau tetap gunakan loopback dan gunakan reverse proxy atau SSH tunnel.

### Opsi 2: Docker (build checkout Compose atau image GHCR yang sudah jadi)

Build dari checkout dengan Docker Compose:

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env            # set POSTGRES_PASSWORD, optionally ANTHROPIC_API_KEY
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
# → http://localhost:8787
```

Kedua perintah build tersebut sama-sama dibutuhkan: `artex-worker` dan `artex-egress-proxy` adalah layanan build-only
yang dibuat instance-nya oleh runner per tugas, dan `docker compose up -d --build` biasa akan melewatkannya
(tugas pertama kemudian gagal dengan `No such image: artex-egress-proxy:local`, #900).

Build checkout memerlukan plugin Docker **buildx** (BuildKit). Docker Desktop dan
get.docker.com menyertakannya; paket distro dan docker CLI dari Homebrew (Colima) mungkin tidak menyertakannya. Jika
`docker buildx version` gagal, instal `docker-buildx-plugin` atau `docker-buildx`, atau di macOS
`brew install docker-buildx`. Tanpa plugin tersebut build berhenti di stage pertama dengan
`failed to parse platform`.

Workflow rilis menerbitkan image multi-arch (`linux/amd64`, `linux/arm64`) ke GitHub
Container Registry pada setiap tag `v*`, dengan tag `:latest`, `:v<version>`, dan `:<version>`.
`0.7.1` sudah diterbitkan dan `docker pull` di bawah ini berfungsi tanpa kredensial GHCR; workflow rilis
memverifikasi bahwa setiap image yang diterbitkan dapat ditarik secara anonim dan menggagalkan job jika tidak.

Container standalone memerlukan database PostgreSQL yang sudah ada dan dapat dijangkau dari container.
Setel variabel `ARTEX_PG_*` di bawah. Contoh ini menggunakan
`host.docker.internal` dari Docker Desktop untuk menjangkau PostgreSQL di host. Pada Docker Engine Linux native, tambahkan
`--add-host=host.docker.internal:host-gateway` ke `docker run` untuk database host, atau gunakan
hostname server database Anda yang dapat dijangkau.

```bash
docker pull ghcr.io/baarai/artex:latest

mkdir -p data keys
docker run -d --name artex \
  --security-opt no-new-privileges:true \
  -p 127.0.0.1:8787:8787 \
  -p 127.0.0.1:8788:8788 \
  -e ARTEX_PG_HOST=host.docker.internal \
  -e ARTEX_PG_PORT=5432 \
  -e ARTEX_PG_USER=artex \
  -e ARTEX_PG_PASSWORD='yourpass' \
  -e ARTEX_PG_DBNAME=artex \
  -e ARTEX_PG_SSLMODE=disable \
  -e ARTEX_JWT_KEY_DIR=/app/keys \
  -v "$PWD/data:/app/data" \
  -v "$PWD/keys:/app/keys" \
  ghcr.io/baarai/artex:latest
# → http://localhost:8787  (docker logs artex | grep "Setup token")
```

Di `docker-compose.yml` dan `docker-compose.ghcr.yml`, `POSTGRES_PASSWORD` diteruskan ke ARTEX sebagai
variabelnya sendiri. Server melakukan percent-encode ke URL koneksi, sehingga password dapat berisi
`/`, `?`, `%`, `@`, `:` atau spasi. Di `.env`, kutip nilai yang berisi `#`, dan tulis `$$` sebagai ganti
`$` literal. Variabel `ARTEX_PG_*` menerima password apa adanya; kutip password tersebut di shell.

Image ini menyertakan toolchain scanner (`nmap`, `nuclei`, `httpx`, `katana`, `ffuf`, `dalfox`,
`sqlmap`, `ripgrep`, `curl`, `npm`, …), template nuclei bawaan
(`$NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates`), wordlist ffuf yang disertakan
(`$WORDLISTS_DIR=/opt/wordlists`: `common.txt`, `api.txt`, `subdomains.txt`,
`params.txt`: lihat `wordlists/README.md`; set upstream yang lebih besar melalui
`wordlists/fetch-seclists.sh`) dan `/app/skills` bawaan. File Compose GHCR di bawah ini
menyimpan `./keys` dan `./data` secara persisten; file tersebut tidak memasang direktori `skills/` host, sehingga
skills bawaan image yang digunakan.

#### Stack Compose dari image yang sudah jadi

`docker-compose.ghcr.yml` menjalankan stack ARTEX + PostgreSQL yang sama dari image rilis, tanpa
build checkout. File tersebut menetapkan `0.7.1` kecuali `ARTEX_IMAGE_TAG` menimpanya. Unduh file tersebut dan
`.env.example` satu kali:

```bash
curl -fsSLO https://raw.githubusercontent.com/BaaRai/ARTEX/main/docker-compose.ghcr.yml
curl -fsSLO https://raw.githubusercontent.com/BaaRai/ARTEX/main/.env.example
cp .env.example .env            # set POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN (openssl rand -hex 32)
docker compose -f docker-compose.ghcr.yml --profile build-only pull
# --profile build-only also pulls artex-worker and artex-egress-proxy. The runner
# starts them per task; without them the stack looks healthy but the first task fails.
docker compose -f docker-compose.ghcr.yml up -d
# → http://localhost:8787  (docker compose -f docker-compose.ghcr.yml logs artex | grep "Setup token")
```

Perbarui stack tanpa checkout git:

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
# --profile build-only also updates artex-worker and artex-egress-proxy, which the
# runner starts per task; a plain pull leaves the old sandbox images in place.
docker compose -f docker-compose.ghcr.yml up -d
```

`ARTEX_IMAGE_TAG` secara default adalah `0.7.1` di `docker-compose.ghcr.yml`; setel ke tag yang lebih baru (misalnya
`ARTEX_IMAGE_TAG=v0.7.2`) untuk menetapkan secara eksplisit, atau ke `latest` agar mengikuti rilis terbaru. Untuk menggunakan
skills kustom, salin ke direktori host dan tambahkan `- ./skills:/app/skills` ke
volume `artex`, yang akan menimpa `/app/skills` bawaan.

#### Docker Desktop di Windows dan macOS

Docker Desktop menjalankan container di dalam VM Linux dan menyajikan direktori host proyek `./data`, `./keys` dan
`./skills` ke dalam container sebagai bind mount yang tidak dapat dikunci oleh server. Self-test isolasi agen
(penurunan privilege yang fail-closed) kemudian menolak untuk memulai, sehingga container `artex`
crash-loop saat startup dengan `self-test failed ... Bash can create files in /app/data`. Saat
startup server berjalan sebagai root dan melakukan `chown`/`chmod` pada path tersebut agar executor agen uid 10001
tidak dapat menulis ke path tersebut; di Docker Desktop hal ini tidak dapat dilakukan: Windows/WSL memaksa bind mount menjadi world-writable
(`0777`) dan mengabaikan `chown`/`chmod`, sedangkan macOS menyajikannya sebagai filesystem `fakeowner` yang melaporkan
`root:root 0755` di dalam container tetapi tidak menegakkannya, sehingga uid 10001 masih dapat membuat file.
(Itulah juga sebabnya workaround `chmod -R go-w` membantu di WSL tetapi tidak berpengaruh di Mac.)

Layer `docker-compose.desktop.yml` di atas file dasar untuk mengganti ketiga bind mount host tersebut dengan
named volume yang dikelola Docker, yang berada di dalam filesystem VM itu sendiri, tempat hardening permission server
berlaku, sehingga isolasi tetap **aktif** (tanpa `-dev-insecure-no-isolation`):

Jika Anda memigrasikan **deployment bind-mount yang sudah ada** yang database Postgres-nya sudah menyimpan
secret terenkripsi, isi named volume `keys` dan `data` **sebelum `up` pertama** (atau setel
`ARTEX_SECRET_KEY`), jika tidak ARTEX akan menolak untuk memulai terhadap database dengan secret yang sudah disegel dan
volume `keys` yang kosong:

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml create artex
docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./keys/. artex:/app/keys
docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./data/. artex:/app/data
```

Kemudian mulai stack:

```bash
# From this checkout — the build-only sandbox images need an explicit build (#900):
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
# or, from the prebuilt image (use -f docker-compose.ghcr.yml in the migration commands above too):
docker compose -f docker-compose.ghcr.yml -f docker-compose.desktop.yml up -d
```

Pertahankan pasangan `-f` yang sama untuk setiap perintah `docker compose` berikutnya (`logs`, `up -d artex`, `down`,
`cp`): `-f docker-compose.yml -f docker-compose.desktop.yml` untuk build lokal, atau
`-f docker-compose.ghcr.yml -f docker-compose.desktop.yml` saat menjalankan image GHCR yang sudah jadi. Named
volume tetap ada setelah rebuild, tetapi `data` dan `keys` tidak lagi dapat dijelajahi langsung di
path proyek: periksa atau cadangkan dengan
`docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data` (dan
yang sama untuk `/app/keys`, dengan mengganti `-f docker-compose.ghcr.yml` untuk GHCR). `/app/skills` diisi
dari skills bawaan image saat volume pertama kali dibuat; dengan checkout lokal Anda dapat
menyegarkannya dengan
`docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./skills/. artex:/app/skills`,
sedangkan instalasi khusus GHCR tanpa checkout dapat menghentikan stack (`down`) dan menghapus
volume `skills` agar startup berikutnya mengisi ulang skills bawaan dari image baru, atau melakukan bind-mount direktori host
berisi skills kustom. **Instalasi native Linux pada filesystem Linux tidak memerlukan overlay ini**
karena bind mount host di sana menegakkan kepemilikan dan mode POSIX, sehingga `docker-compose.yml` default
sudah lolos self-test dan mempertahankan `./data`, `./keys` dan `./skills` di host. (Catatan: Docker
Engine di dalam WSL2 dengan repositori di bawah `/mnt/c` terkena keterbatasan bind-mount `0777` yang sama seperti
Docker Desktop: gunakan overlay ini atau pindahkan repositori ke filesystem ext4 Linux native milik
WSL2.)

Untuk MCP jarak jauh Anda dapat memilih `http` (Streamable HTTP) atau `sse` (SSE legacy) di pengaturan sistem.
Server SSE legacy biasanya membuat event stream dengan `GET /sse` dan menerima JSON-RPC melalui
`/message?sessionId=...`; konfigurasikan URL sebagai `/sse` dan kirim `Authorization: Bearer <token>`.

### Opsional: analisis biner statis Ghidra

Sidecar opsional menambahkan `analyzeHeadless` Ghidra di balik tool `ghidra_*` bawaan dan
skill `ghidra`: unggah biner dari direktori run, polling analisisnya, lalu decompile fungsi,
daftar string dan peringkat attack surface. Biner dianalisis, tidak pernah dieksekusi.

```bash
docker compose -f docker-compose.yml -f docker-compose.ghidra.yml up -d
```

Overlay opt-in memulai image `ghidra-headless-rest` yang dipin ke digest pada network Compose terisolasi `internal: true`
(tanpa port host, tanpa egress keluar, `read_only`, `cap_drop: ALL`,
`no-new-privileges`, `pids_limit`/`mem_limit`/`cpus`) dan melampirkan `artex` ke `default` dan juga
`ghidra-internal` (`ARTEX_GHIDRA_URL=http://ghidra:9090`). Tanpa overlay tidak ada yang berubah dan
tool melaporkan bahwa layanan belum dikonfigurasi. Lihat [`docs/ghidra.md`](docs/ghidra.md) untuk
trust boundary, daftar tool, penggunaan resource dan troubleshooting.

### Opsi 3: biner yang sudah jadi (Rilis)

Unduh zip untuk platform Anda dari [Rilis](https://github.com/BaaRai/ARTEX/releases). Zip tersebut
berisi `artex`, `start.sh` (`start.bat` di Windows), `skills/` dan `config.example.json`:

```bash
cp config.example.json config.json   # fill in the database connection
./start.sh                           # → http://localhost:8787
```

Mulai dengan `start.sh` / `start.bat`, bukan `./artex`: skrip tersebut adalah daemon yang me-restart proses
setelah backoff. Untuk menjaganya tetap berjalan di background: `nohup ./start.sh >artex.log 2>&1 &`.

#### Memverifikasi rilis

Setiap rilis melampirkan `SHA256SUMS` dan SBOM CycloneDX, `artex-<tag>.cdx.json` (modul Go di
biner linux/amd64, `package-lock.json` frontend, `go.mod`/`go.sum`), di samping zip. Zip tersebut
juga membawa atestasi build provenance GitHub. Rilis yang diterbitkan sebelum penambahan ini
tidak memiliki keduanya.

```bash
sha256sum -c SHA256SUMS                           # add --ignore-missing if you downloaded only some zips
gh attestation verify <zip> --repo BaaRai/ARTEX   # built by this repository's release workflow
```

### Opsi 4: membuat biner tunggal dari source

Memerlukan Node.js >= 20.9 (Node 22 LTS disarankan; frontend menggunakan Next.js 16) dan Go. `./build.sh` memeriksa versi Node di awal.

```bash
cd web && npm ci && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
./start.sh
```

Hanya `-tags embedui` yang menanamkan frontend ke dalam biner.

### Opsi 5: arsip rilis lintas platform

`build.sh` membangun dan menanamkan frontend, menghapus debug info, dan menulis zip untuk Linux
amd64/arm64, macOS amd64/arm64 dan Windows amd64 secara default:

```bash
./build.sh --release
# output: dist/artex-<version>-*.zip

ARTEX_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
./build.sh --target linux/amd64 --upx
```

UPX dinonaktifkan secara default: biner self-extracting mungkin tidak kompatibel dengan sebagian kernel,
lingkungan virtualisasi atau kebijakan keamanan. Teruskan `--upx` hanya setelah memastikan runtime target
mendukungnya.

---

## Konfigurasi

**Database** (`config.json`, `ARTEX_PG_DSN`, atau variabel lingkungan `ARTEX_PG_*`, lihat [PostgreSQL eksternal](#external-postgresql)):

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "yourpass",
    "dbname": "artex", "sslmode": "disable"
  }
}
```

**LLM**: `export ANTHROPIC_API_KEY=sk-...` (atau `OPENAI_API_KEY`), atau konfigurasi di halaman "LLM Configuration" pada UI, yang juga dapat menambahkan server Ollama lokal sebagai provider tanpa kunci (format "Ollama", base URL default `http://127.0.0.1:11434/v1`). Opsional: `ARTEX_LLM_PROVIDER` (`anthropic | openai | openai-responses | ollama | bedrock-gateway`), `ARTEX_LLM_MODEL`, `ARTEX_LLM_BASE_URL`, `ARTEX_LLM_PROXY`. Daftar model dan uji koneksi hanya menjangkau alamat publik; untuk menguji server lokal, tambahkan `host:port` persisnya ke `ARTEX_LLM_PRIVATE_ENDPOINTS` (dipisahkan koma, misalnya `host.docker.internal:11434`). Pada model self-hosted, lihat [docs/local-models.md](docs/local-models.md) untuk empat pengaturan yang menentukan apakah suatu tugas dapat selesai berdasarkan bukti.

**Hal yang perlu diperhatikan untuk base URL**: untuk format Anthropic, masukkan host **tanpa** `/v1` (misalnya `https://api.anthropic.com`); ARTEX menambahkan `/v1/messages`. Provider format OpenAI menambahkan `/chat/completions` (atau `/responses` untuk `openai-responses`), jadi base URL mereka **memang** berakhiran `/v1` (misalnya `https://api.openai.com/v1`).

**Argumen tambahan Responses**: Untuk profil **OpenAI (Responses API)**, masukkan objek JSON di **Extra arguments (JSON)** untuk menambahkan field level atas ke setiap request. ARTEX menolak field yang sudah dikendalikannya, termasuk `store` dan `prompt_cache_key`. Misalnya, proyek [Daybreak Blue](https://developers.openai.com/api/docs/guides/daybreak) yang disetujui menggunakan `gpt-5.6-sol` dapat memasukkan `{"access_programs":{"cyber":"daybreak_blue"}}`. Pilih model dan nilai access-program dari panduan yang ditautkan; UI tidak menyimpulkan program dari nama model. Uji koneksi sebelum menggunakan profil.

**Gateway yang kompatibel dengan OpenAI**: provider apa pun yang menyediakan endpoint `/v1/chat/completions` gaya OpenAI dapat dipakai melalui format **OpenAI**, tidak perlu format khusus. Buat profil dengan format **OpenAI**, atur **Base URL** ke root `/v1` milik gateway, tempelkan kuncinya, lalu klik tombol **↻** di samping *Model* untuk memuat katalog provider (`GET /v1/models`) dan memilih model; model yang ditambahkan provider kemudian akan muncul pada refresh berikutnya. Misalnya, gateway di `https://api.example.com/v1` menggunakan kunci API dari konsolnya.

**Gateway Bedrock**: pilih **Bedrock gateway** di System → LLM untuk gateway yang mengekspos path Bedrock `InvokeModel` dan `InvokeModelWithResponseStream` serta menerima autentikasi bearer token. Masukkan base URL gateway (misalnya, `https://gateway.example.com/bedrock`), ID model Bedrock lengkap, dan token di **Bearer token**. Jika diperlukan, masukkan header statis sebagai satu `Name: Value` per baris di **Custom gateway headers**. ARTEX menambahkan `/model/{model}/invoke` (atau `/invoke-with-response-stream`), mengirim `anthropic_version: bedrock-2023-05-31`, dan mendekode stream event biner Bedrock. InvokeModel dapat mengembalikan pesan Anthropic atau chat completion OpenAI (`choices[].message.content`, dengan reasoning di `message.reasoning`); ARTEX menyesuaikan chat completion menjadi bentuk pesan yang sama, termasuk saat tiba sebagai frame `chat.completion.chunk`. Jika gateway menolak body request Anthropic dengan HTTP 400, ARTEX mencoba sekali lagi dengan body chat-completion OpenAI dan mempertahankan format tersebut untuk request berikutnya. Masukkan ID model secara manual; format gateway ini tidak memiliki operasi daftar model. Nilai token dan custom header dienkripsi di database dan bersifat write-only di UI. Mengedit URL gateway mengharuskan memasukkan kembali token, sehingga kredensial tersimpan tidak dapat dikirim ke host lain dengan mengubah URL. Format ini untuk gateway dengan autentikasi bearer; AWS Bedrock langsung dengan kredensial SigV4 tidak didukung.

Untuk penyiapan berbasis environment, atur `ARTEX_LLM_PROVIDER=bedrock-gateway`, `ARTEX_LLM_BASE_URL`, `ARTEX_LLM_MODEL`, dan `ARTEX_LLM_API_KEY`. Opsional `ARTEX_LLM_CUSTOM_HEADERS` menggunakan format `Name: Value` yang sama, dipisahkan baris baru.

**Penyimpanan arsip tugas**: disk lokal secara default. Atur `ARTEX_ARCHIVE_STORAGE=s3` untuk menyimpan paket tugas cold di bucket yang kompatibel dengan S3 dan melepaskan ruang paket lokalnya setelah verifikasi. Arsip lokal yang ada tetap dapat digunakan. Lihat [Penyimpanan arsip tugas](docs/task-archive-storage.md) untuk konfigurasi, izin, pemeriksaan integritas, kebutuhan disk sementara, dan pemulihan.

**Konkurensi**: agen kerja per tugas, di "System Settings" (default 3).

**Batas output tidak tepercaya (aktif secara default)**: hasil tool untuk worker, planner, chat, dan agen utama dibingkai di antara penanda yang ditandai nonce agar model memperlakukannya sebagai data, bukan instruksi. Jika tidak diatur atau kosong, batas ini aktif; atur `ARTEX_UNTRUSTED_BOUNDARY=0` (atau `false` / `off` / `no`) untuk menonaktifkannya. Biaya: sekitar 154 byte per hasil tool ditambah satu catatan sistem.

**Polling dan loop kegagalan**: worker yang mengulang panggilan Bash atau WebFetch read-only yang sama, dengan jeda sleep di antara panggilan, dan mendapatkan respons yang sama akan berhenti untuk menunggu input operator. Perlindungan yang sama mencakup `ExecuteExtraTool` (setiap tool kustom yang ditunda dan setiap tool MCP) dan panggilan `mcp__…` langsung. Signature adalah nama tool ditambah fingerprint JSON kanonis dari parameternya, jadi urutan kunci dan whitespace tidak menyembunyikan pengulangan, dan panggilan Bash atau WebFetch yang dibungkus tetap menggunakan aturan tool tersebut yang sudah ada. Secara default, respons yang berubah memulai rangkaian baru, bahkan untuk pembacaan browser. Klasifikasi otomatis hanya menggunakan bagian tool dari `mcp__<server>__<tool>` untuk mengenali wait dan write. `__` tambahan membuat batasnya ambigu dan mereset rangkaian. Penulisan (seperti `click`, `type`, `fill`, `submit`, atau HTTP `POST` / `PUT` / `PATCH` / `DELETE`) memutus rangkaian. `SearchExtraTools`, `ask_operator`, `record_fact`, dan tool platform lainnya tetap meresetnya. Tiga pengulangan adalah default (`ARTEX_ANTIPOLL_REPEAT`, integer 2-100; tidak diatur atau tidak valid tetap 3). Atur `ARTEX_ANTIPOLL_EXTRA_RESPONSE_HASH=0` (atau `false` / `off` / `no`) untuk menghitung pembacaan extra-tool hanya berdasarkan signature panggilan. Jika tidak, respons harus cocok. `ARTEX_ANTIPOLL_EXTRA_TOOLS` adalah daftar nama tool persis tambahan atau prefix yang berakhiran `*` (`browser_*`), dipisahkan koma, untuk tool yang berjalan di luar `ExecuteExtraTool` dan `mcp__…`. Untuk menimpa klasifikasi otomatis, daftar nama tool lengkap dipisahkan koma. Daftar ini kosong secara default, mengabaikan huruf besar/kecil, dan tidak menerima wildcard. Gunakan nama yang sama untuk panggilan langsung dan untuk tool di dalam `ExecuteExtraTool`. Tidak perlu entri `ARTEX_ANTIPOLL_EXTRA_TOOLS` terpisah.

```dotenv
ARTEX_ANTIPOLL_READ_TOOLS=mcp__foo__get_status
ARTEX_ANTIPOLL_WAIT_TOOLS=mcp__foo__wait
ARTEX_ANTIPOLL_MUTATE_TOOLS=mcp__foo__custom_action
```

Pembacaan menggunakan pemeriksaan respons normal. Wait berlaku seperti `Sleep`: hasilnya, bahkan `OK` atau string kosong, tidak menggantikan pembacaan sebelumnya. Penulisan mereset rangkaian. Jika nama muncul di beberapa daftar, penulisan didahulukan daripada wait, dan wait didahulukan daripada pembacaan. Aturan tetap untuk `Bash`, `WebFetch`, `Sleep`, dan nama reserved seperti `record_fact` dan `knowledge_lookup` masih berlaku.

Loop kegagalan terpisah akan menghentikan worker setelah panggilan yang sama gagal dengan error yang sama tiga kali (`ARTEX_FAILLOOP_REPEAT`, default dan rentang yang sama), dan kegagalan `ExecuteExtraTool` atau MCP dihitung di bawah nama tool dalam. Kedua knob tidak mengubah pencocokan Bash atau WebFetch.

**Profil noise (nonaktif secara default)**: `ARTEX_NOISE_PROFILE` mengatur tempo request yang dikirim ARTEX ke target (WebFetch, tool kustom HTTP, probe enrich). Tidak diatur atau `off` mempertahankan perilaku saat ini: tanpa batas, tanpa cache. `quiet` = 2 req/s per host (burst 4, 1 in flight), `balanced` = 5 req/s (burst 10, 2 in flight), `aggressive` = 20 req/s (burst 40, 4 in flight). Profil menambahkan jitter, melakukan backoff pada 429/503 (menghormati `Retry-After`, retry terbatas, hanya GET/HEAD/OPTIONS), mendeduplikasi GET in-flight yang identik dan menyimpannya di cache dalam waktu singkat (60/30/10 s; tidak pernah POST/PUT/PATCH/DELETE), serta mencatat baris noise per host setiap menit. `ARTEX_TARGET_USER_AGENT` mengatur User-Agent pada request target yang tidak membawanya. Dengan penangkapan traffic aktif, perintah Bash yang menggunakan proxy (curl, wget, python-requests) juga diatur temponya, per host dengan rate dan jitter yang sama, dan dihitung dalam baris per host yang sama. Batas in-flight, retry, dan cache hanya berlaku untuk request ARTEX sendiri. Ini adalah best effort, bukan batas keamanan. Scanner mentah seperti nmap tidak diatur temponya, begitu juga perintah yang melewati proxy (`--noproxy`, variabel proxy yang dihapus). Dengan capture nonaktif, tidak ada yang diluncurkan dari Bash yang diatur temponya. Blok prompt low-and-slow menyediakan flag rate dalam setiap kasus. Kartu **Target noise** di System settings mengatur profil saat runtime (tanpa restart) dan menampilkan penghitung per host; setelah disimpan, pengaturan tersebut didahulukan daripada `ARTEX_NOISE_PROFILE`.

**Egress enrich DNS (batasnya sendiri)**: mesin enrich async melakukan query DNS secara langsung, bukan melalui proxy perekam, jadi HTTP proxy yang dikonfigurasi tidak membawa maupun menyembunyikan lookup tersebut. `ARTEX_DNS_RESOLVERS` memilih resolver: tidak diatur menggunakan `/etc/resolv.conf` dari deployment, `off` menonaktifkan enrich DNS, dan daftar `IP`, `IP:port`, atau `host:port` yang dipisahkan koma membatasi ke resolver tersebut. Tanpa resolver yang dapat digunakan, enrich tetap nonaktif, bukan fallback ke resolver publik.

**User-Agent scanner (opt-in per tugas)** menambahkan User-Agent ARTEX yang stabil ke request target yang didukung agar defender dapat mengkorelasikannya dengan penilaian yang disetujui. Lihat [panduan konfigurasi dan triase WAF](docs/scanner-user-agent.md).

**Panduan agen low-and-slow (nonaktif secara default)**: saat profil noise diatur, planner, worker, agen utama, dan agen chat menerima blok prompt milik kode dengan batas per host dari profil serta flag rate/delay yang tepat untuk scanner yang terpasang. Blok ini memberi tahu mereka untuk menguji satu host pada satu waktu, melakukan backoff pada 429/503, dan tidak pernah menaikkan rate untuk memenuhi deadline.

**Anggaran run (nonaktif secara default)**: `ARTEX_TASK_BUDGET_TOKENS` / `ARTEX_TASK_BUDGET_TURNS` membatasi total pengeluaran tugas (putaran planner dan worker); `ARTEX_INTENT_BUDGET_TOKENS` / `ARTEX_INTENT_BUDGET_TURNS` membatasi satu run worker. Tidak diatur atau `0` berarti tidak terbatas. Worker tidak dimulai saat sisa anggaran tugas tidak dapat menanggung perkiraan biayanya (rata-rata worker yang selesai, jika tidak 50,000 token dan 10 turn). Mendekati cadangan wrap-up (yang lebih besar antara 5% dan 20,000 token, serta 2 turn) tugas memasuki wrap-up paksa: planner menulis ringkasan dan penilaian tujuan akhir, dan worker hanya boleh menulis kembali. Tugas kemudian berakhir `done` jika tujuannya terpenuhi, jika tidak `timeout`. Putaran planner normal hanya dimulai saat sisa anggaran menanggung perkiraan planner dan worker berikutnya; setelah pengeluaran melebihi anggaran tugas ditambah cadangan, putaran planner akhir dilewati dan tugas diselesaikan tanpa penilaian tujuan akhir (`timeout`). Batas bawah praktis: di bawah 50,000 token tidak ada worker yang dimulai; 50,000-70,000 biasanya menghasilkan satu worker lalu wrap-up; pilih jauh di atas 70,000 untuk eksplorasi nyata. Baris planner, worker, judge, dan compactor di `llm_usage` dihitung kembali ke batas saat ledger dibuat, termasuk setelah restart dan setelah run yang dihidupkan kembali menghilangkan ledgernya. Tugas yang dipulihkan dan sudah berada di dalam cadangan wrap-up tidak mendapat worker lain: hanya cadangan tersebut yang tersisa, dan run melakukan wrap-up. Penghidupan kembali otomatis dari tool agen (`set_goals`, `add_intent`) menolak tugas yang timeout, settling, dan kehabisan anggaran; operator dapat melanjutkan dari konsol atau chat selama tidak ada anggaran run yang habis. Chat, dekomposisi tujuan, dan pertanyaan samping disimpan pada tugas yang sama dan tidak dihitung. Rata-rata per worker tidak dipulihkan (baris usage tidak memiliki batas run), jadi perkiraan dimulai dari default hingga worker selesai di proses ini.

**Flag umum**: `./start.sh -addr :8787 -proxy :8788` (`-addr` frontend/API, `-proxy` proxy perekam traffic).

### PostgreSQL eksternal

ARTEX sudah mendukung instance PostgreSQL 16+ eksternal, layanan `postgres` di `docker-compose.yml` hanya default bawaan. Karena database adalah konfigurasi startup dan satu-satunya sumber kebenaran sistem, tidak ada pengalih database runtime di UI: ubah variabel lingkungan dan restart server untuk mengarah ke instance lain.

Konfigurasikan koneksi dengan string koneksi lengkap atau bagian individual:

- **`ARTEX_PG_DSN`**: URL koneksi PostgreSQL lengkap (misalnya `postgres://artex:pass@db.example.internal:5432/artex?sslmode=require`). Saat diatur, nilainya didahulukan daripada variabel `ARTEX_PG_*` dan Anda bertanggung jawab untuk percent-encoding setiap karakter khusus URL pada username atau password.
- **Bagian `ARTEX_PG_*`** (disarankan saat password mengandung `/`, `?`, `%`, `@`, `:`, atau spasi, ARTEX melakukan percent-encoding pada user dan password dan menghapus `ARTEX_PG_PASSWORD` dari environment saat startup):
  - `ARTEX_PG_HOST`: host PostgreSQL
  - `ARTEX_PG_PORT`: port PostgreSQL (default `5432`)
  - `ARTEX_PG_USER`: pengguna database
  - `ARTEX_PG_PASSWORD`: password database (mentah, bukan URL-encoded)
  - `ARTEX_PG_DBNAME`: nama database
  - `ARTEX_PG_SSLMODE`: mode TLS (`disable`, `require`, `verify-ca`, `verify-full`)

#### Compose tanpa layanan `postgres` bawaan

Untuk menjalankan ARTEX terhadap server PostgreSQL eksternal dengan Docker Compose, hapus layanan `postgres`, blok `depends_on`, dan volume `pgdata` dari `docker-compose.yml`, dan arahkan `artex` ke database Anda:

```yaml
services:
  artex:
    image: ghcr.io/baarai/artex:latest
    security_opt:
      - "no-new-privileges:true"
    environment:
      # Option A: individual parts (recommended; percent-encodes special characters)
      ARTEX_PG_HOST: ${ARTEX_PG_HOST:?Set ARTEX_PG_HOST in .env}
      ARTEX_PG_PORT: ${ARTEX_PG_PORT:-5432}
      ARTEX_PG_USER: ${ARTEX_PG_USER:-artex}
      ARTEX_PG_PASSWORD: ${ARTEX_PG_PASSWORD:?Set ARTEX_PG_PASSWORD in .env}
      ARTEX_PG_DBNAME: ${ARTEX_PG_DBNAME:-artex}
      ARTEX_PG_SSLMODE: ${ARTEX_PG_SSLMODE:-require}
      # Option B: full DSN (overrides ARTEX_PG_* when set)
      # ARTEX_PG_DSN: ${ARTEX_PG_DSN}
      ARTEX_JWT_KEY_DIR: /app/keys
    ports:
      - "${ARTEX_BIND_ADDR:-127.0.0.1}:8787:8787"
      - "127.0.0.1:8788:8788"
    volumes:
      - ./data:/app/data
      - ./keys:/app/keys
    restart: unless-stopped
```

#### Penggunaan disk lokal (`data/`)

Memindahkan PostgreSQL ke host eksternal **tidak** memindahkan direktori runtime `data/` dari disk lokal. `data/` tetap menyimpan blob traffic HTTP/TCP yang tumpah (`data/traffic/_blobs`), transkrip LLM, file kerja tugas, dan arsip tugas lokal, jadi workload berat masih dapat memenuhi disk host jika `data/` berada di volume kecil. Pasang `data/` pada volume berukuran sesuai, dan pertimbangkan mengatur `ARTEX_ARCHIVE_STORAGE=s3` (lihat [Penyimpanan arsip tugas](docs/task-archive-storage.md)) untuk memindahkan arsip tugas cold ke object storage.

### Deployment reverse proxy (HTTPS / hanya mengekspos 443)

Frontend, API, dan stream SSE berbagi port 8787 (binary mendengarkan di `127.0.0.1:8787` secara default; container Docker menerbitkan pada `127.0.0.1`), dan activity stream bersifat same-origin secara default, jadi **tidak perlu `NEXT_PUBLIC_SSE_BASE`**: ekspos 443 dan jaga 8787 tetap internal.

SSE mempertahankan koneksi berumur panjang dengan push berkelanjutan, jadi proxy **harus menonaktifkan buffering**; jika tidak, browser terhubung tetapi tidak pernah menerima event.

Redirect HTTP biasa terlebih dahulu, agar URL `http://` yang di-bookmark tidak pernah mencapai aplikasi tanpa enkripsi:

```nginx
server {
    listen 80;
    server_name your.domain.com;
    return 301 https://$host$request_uri;
}
```

Lalu server TLS:

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        # 512 MiB combined file limit plus 1 MiB of multipart metadata.
        client_max_body_size 513m;
        proxy_request_buffering off;

        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        # SSE essentials: buffering off, long timeouts, HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

**Batas rate login di belakang proxy**: login mengizinkan 10 percobaan per menit per IP klien. Di belakang proxy setiap request berasal dari alamat proxy, jadi tanpa penyiapan lebih lanjut semua pengguna berbagi satu anggaran dan penyerang yang gagal login 10 kali memblokir semua orang, termasuk admin, hingga 15 menit. Pertahankan baris `X-Forwarded-For` dan atur `ARTEX_TRUSTED_PROXIES` (CIDR dipisahkan koma, kosong secara default) ke alamat asal koneksi proxy yang dilihat ARTEX:

- **nginx dan ARTEX sama-sama di host** (binary, `./start.sh`): peer adalah `127.0.0.1`; mulai ARTEX dengan `ARTEX_TRUSTED_PROXIES=127.0.0.1/32`.
- **nginx di host, ARTEX di Docker** (`docker-compose.yml`): koneksi mencapai container dari gateway bridge Docker (alamat `172.x`), bukan dari `127.0.0.1`. Temukan dengan `docker network inspect artex_default --format '{{(index .IPAM.Config 0).Gateway}}'` (network adalah `<project directory>_default`), masukkan `ARTEX_TRUSTED_PROXIES=<gateway>/32` di `.env`, lalu `docker compose up -d`.

Untuk peer dalam daftar tersebut, ARTEX membaca `X-Forwarded-For` dari kanan dan mengambil alamat pertama yang bukan proxy tepercaya; dari peer lain header diabaikan. Percayai hanya proxy yang Anda jalankan: peer tepercaya dapat mengklaim alamat klien apa pun.

**Header keamanan**: setiap respons membawa `X-Content-Type-Options: nosniff`, kebijakan referrer same-origin, dan CSP `frame-ancestors 'self'`; dokumen konsol tambahan mendapat `Permissions-Policy` dan COOP/CORP. `Strict-Transport-Security` hanya dikirim saat request diketahui HTTPS: langsung melalui TLS, atau melalui `X-Forwarded-Proto: https` dari proxy tepercaya. Daftar yang sama di atas mengaktifkannya, jadi dengan nginx di depan, server 443 membalas dengan HSTS setelah Anda mengatur `ARTEX_TRUSTED_PROXIES`.

> Hanya saat SSE membutuhkan origin berbeda dari halaman (misalnya subdomain khusus) Anda perlu mengatur `NEXT_PUBLIC_SSE_BASE` **pada waktu build** (nilainya tertanam ke dalam bundle statis selama `next build`; mengaturnya saat runtime container tidak berpengaruh).

---

## Operasi

### Pemecahan masalah panggilan tool kosong

Di transkrip sesi tugas, perluas panggilan tool yang terdampak dan bandingkan **Command** dan
**Output**. Penanda `UNTRUSTED_OUTPUT` menunjukkan batas di sekitar output tool. Penanda tersebut
memang diharapkan dan sebaiknya tetap aktif selama pemecahan masalah.

- **Command menampilkan `{}`.** Input tool yang tercatat merupakan objek JSON kosong. Untuk tool yang
  memerlukan perintah, ini berarti argumen perintahnya hilang. Periksa model dan versi mana yang
  menghasilkan panggilan tersebut.
- **Command menampilkan `(empty)` atau `(failed to load)`.** Transkrip tidak memiliki detail input
  untuk ditampilkan atau tidak dapat mengambilnya. Jika catatan sesi berisi perintah, sertakan
  perbedaan tersebut dalam laporan.
- **Output menampilkan `[]`.** Ini adalah isi hasil yang tercatat. Periksa indikator keberhasilan
  atau kegagalan baris tersebut dan inputnya secara terpisah sebelum menyimpulkan apa yang dijalankan.

Untuk masalah yang berulang, bagikan versi atau commit ARTEX, model dan versinya, serta kutipan
input dan hasil yang terdampak yang sudah disanitasi. Hapus kredensial, data target, dan konten
sensitif lainnya sebelum membagikan.

### Meninjau advis kerentanan yang diterbitkan

Lihat [Meninjau advis kerentanan yang diterbitkan](docs/operator-advisory-review.md) untuk
alur peninjauan CVE dan GHSA.

### Cadangan

`scripts/backup.sh` membuat dump database Postgres (dan secara opsional direktori data) dengan
output berstempel waktu dan rotasi:

```bash
scripts/backup.sh --with-data          # db dump + host data/ archive, keep 14
scripts/backup.sh --keep 7             # db only, keep 7
```

> **Dengan `docker-compose.desktop.yml` (named volume):** `--with-data` mengarsipkan direktori host `./data`,
> bukan volume `data` yang dikelola Docker. Cadangkan named volume tersebut secara langsung melalui
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data`
> (gunakan `-f docker-compose.ghcr.yml -f docker-compose.desktop.yml` untuk GHCR), atau arsipkan dengan
> `docker run --rm -v <project>_data:/from:ro -v "$PWD/backups":/to alpine tar -czf /to/artex-data.tar.gz -C /from .`
> (dengan `<project>_data` sebagai volume `data` proyek Compose, periksa nama volume dengan
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml config --volumes` dan
> `docker volume ls`; cadangkan volume `keys` proyek dengan cara yang sama).

Dengan layanan `postgres` berjalan dan database target kosong, pulihkan dump tersebut:

```bash
gunzip -c backups/artex-db-<timestamp>.sql.gz | docker compose exec -T postgres \
  sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

Secret yang disimpan (kunci API LLM, proxy dan header khusus gateway, env MCP, kredensial tugas,
konfigurasi kanal notifikasi, token bot obrolan, kunci pencarian Brave/Tavily, pencarian web dan
proxy global, spesifikasi eksekusi tool khusus, aturan penulisan ulang capture-proxy) dienkripsi
di database dengan kunci di `keys/secret.key` (dibuat pada saat pertama kali dijalankan, mode 0600,
di samping `jwt.key`). **Cadangan database tanpa kunci tersebut tidak dapat memulihkan secret
tersebut**: cadangkan `keys/` bersama dump, secara terpisah. Deployment tanpa disk persisten
menetapkan `ARTEX_SECRET_KEY` (32 byte, base64 atau hex, mis. `openssl rand -base64 32`). ARTEX
menolak untuk memulai ketika database menyimpan secret terenkripsi dan tidak ada kunci yang tersedia.

Contoh cron harian (03:20, crontab operator):

```
20 3 * * * cd /path/to/ARTEX && scripts/backup.sh --with-data >> backups/backup.log 2>&1
```

### Memperbarui dan meningkatkan versi

> Peningkatan versi mengganti program dan tidak pernah menyentuh data: volume Postgres `pgdata`, `./data`
> (indeks lalu lintas, berkas tugas, transkrip), `./keys` (`jwt.key`, `secret.key`) dan `./skills`
> dipertahankan. **Tidak diperlukan langkah database manual**: pada setiap kali dijalankan ARTEX
> menerapkan baseline `schema.sql` yang tertanam, kemudian migrasi bernomor yang tertunda dari
> `db/migrations/`, secara berurutan, masing-masing dalam transaksinya sendiri. Memulai ulang binary
> baru merupakan proses peningkatan versi. Cadangkan `./data`, `keys/` dan database sebelum
> meningkatkan versi.

> **Pada [overlay Docker Desktop](#docker-desktop-on-windows-and-macos) (Windows/macOS)**, `data`,
> `keys` dan `skills` merupakan named volume, bukan direktori host. `data` dan `keys` terbawa ke
> peningkatan versi dengan cara yang sama, tetapi volume `skills` hanya diisi dari image saat pertama
> kali dibuat, sehingga skills bawaan yang diperbarui pada image yang lebih baru tidak mencapai
> volume yang sudah ada. Setelah meningkatkan versi, perbarui volume tersebut dari checkout lokal
> dengan `docker compose -f docker-compose.yml -f
> docker-compose.desktop.yml cp ./skills/. artex:/app/skills`, atau, untuk instalasi GHCR tanpa
> checkout, hentikan stack terlebih dahulu (`docker compose -f docker-compose.ghcr.yml -f
> docker-compose.desktop.yml down`, atau `-f docker-compose.yml` untuk build lokal) sebelum menghapus
> volume (`docker volume rm <project>_skills`, periksa nama volume proyek melalui `docker compose ... config --volumes` / `docker volume ls`) agar proses berikutnya mengisi ulang skills bawaan dari image baru
> (sebagai alternatif, bind-mount direktori host berisi skills khusus).

**Banner pembaruan (opt-in, nonaktif secara default)**: mulai ARTEX dengan `ARTEX_UPDATE_CHECK=1`
untuk meminta tag terbaru dari API rilis publik GitHub, paling banyak sekali per 24 jam (disimpan
dalam cache di memori; pemeriksaan yang gagal tidak dicoba ulang dalam rentang waktu tersebut).
Ketika rilis lebih baru, UI web menampilkan strip yang dapat ditutup yang menaut ke Releases.
Permintaan hanya mengirim `User-Agent: artex-update-check`. Jika tidak ditetapkan, ARTEX tidak
membuat permintaan pembaruan dan tidak menampilkan banner.

#### Meningkatkan versi dari clone yang dibuat sebelum 2026-10-23

Riwayat repositori ditulis ulang pada hari itu untuk menghapus alamat email pribadi dari metadata
commit. Clone yang dibuat sebelum itu tidak dapat melakukan fast-forward, dan `./update.sh` kini
berhenti alih-alih membangun ulang kode lama secara diam-diam. Lakukan pemulihan satu kali, kemudian
tingkatkan versi seperti biasa:

```bash
git stash                 # only if you have local changes
git fetch origin
git reset --hard origin/main
git stash pop             # only if you stashed
```

Data Anda tidak terpengaruh: `./data`, volume `pgdata` dan `./skills` bukan bagian dari riwayat git.

#### Opsi 1: skrip pembaruan sekali klik

```bash
cd ARTEX
./update.sh
```

Skrip ini secara opsional menjalankan `git pull`, kemudian menawarkan **① pembaruan Docker**
(membangun ulang image panel, runner dan sandbox, kemudian membuat ulang `artex` dan
`artex-runner`) atau **② pembaruan build lokal** (membangun ulang aset statis frontend, kemudian
mengompilasi ulang `./artex`; mulai ulang proses agar pembaruan tersebut berlaku).

#### Opsi 2: Docker (image Compose atau GHCR)

```bash
cd ARTEX
git pull
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d artex artex-runner
docker image prune -f            # optional
```

Build `--profile build-only` menjaga image sandbox per tugas tetap terkini dengan checkout, sama
seperti yang dilakukan `./update.sh`; tanpa build tersebut, pull yang mengubah `Dockerfile.worker`
atau `Dockerfile.egress-proxy` akan membuat stack yang berjalan tetap menggunakan image lama (#900).

Jika menjalankan container `ghcr.io/baarai/artex` yang telah dibuat sebelumnya secara langsung,
pull tag baru (`docker pull
ghcr.io/baarai/artex:latest` atau tag yang dipin `:v<version>`) dan buat ulang container dengan
mount `/app/data` dan `/app/keys` yang sama. Jika menjalankan stack Compose yang telah dibuat
sebelumnya, pembaruannya adalah:

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

#### Opsi 3: binary yang telah dibuat sebelumnya

Unduh zip baru, hentikan proses lama, timpa `artex` dan `skills/` (pertahankan `config.json` dan
`data/`), kemudian mulai ulang:

```bash
cp -r <extracted dir>/skills ./ && cp <extracted dir>/artex ./
./start.sh
```

#### Opsi 4: build dari sumber

```bash
git pull
cd web && npm ci && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
# restart ./start.sh
```

---

## Pengembangan

```bash
./dev.sh    # backend(:8787) + traffic proxy(:8788) + frontend next dev(:5173) → http://localhost:5173
```

- Backend: `go run ./cmd/artex` (tanpa `-tags embedui`, frontend tidak disematkan)
- Frontend: `cd web && npm run dev` (`/api` diteruskan melalui reverse proxy ke backend, dengan hot reload)
- Pengujian: `go test ./...`
- Jalankan pemeriksaan CI cepat secara lokal: `./scripts/verify.sh` (tambahkan `--full` untuk `-race` dan build web statis; tambahkan `--security` untuk `govulncheck`)
- Pemindaian keamanan: instal `govulncheck` dan jalankan `./scripts/verify.sh --security` (CI menjalankan ini pada setiap push dan pull request)
- Pratinjau mock (tanpa backend): `cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

---

## Arsitektur

ARTEX adalah **sistem pengujian penetrasi otonom berbasis LLM multi-agent**: backend monolit Go (dengan UI Next.js yang disematkan) + PostgreSQL. Kemampuan agent berasal dari SDK [`norma`](https://github.com/Autumn-27/norma) (`agentcore` / `tool` / `permission` / `harness` /
`memory` / `transcript`). Intinya adalah **arsitektur dual-graph**, ditambah dua mekanisme otonomi: **pertukaran informasi antar-worker di level proses** dan **todolist bersama multi-round milik planner**.

```mermaid
flowchart TB
  subgraph FE["Frontend Next.js (go:embed embedded single binary)"]
    UI["Dashboard · Tasks · Assets · Coverage graph · Traffic · Workspace · System settings"]
  end
  subgraph SRV["server (Go net/http)"]
    API["REST /api/*  JWT auth  SSE"]
    ENG["engine scheduling loop"]
    MGR["Manager  task/engine/store lifecycle"]
  end
  subgraph AG["agent (norma SDK)"]
    GO["goals  goal decomposition + scope extraction"]
    PL["planner  the planner (sole intent generator)"]
    WK["worker  executor ×N"]
    MA["mainagent  human-in-the-loop"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["Asset graph  assets / companies / task_scope"]
    EGRAPH["Exploration graph  exploration_nodes / anchors / activity"]
  end
  subgraph SUB["Supporting subsystems"]
    PROXY["Traffic recording proxy  MITM + CA tracing"]
    GUARD["guard / intercept  tool approval gate"]
    ENR["enrich  DNS / HTTP async enrichment"]
    EXT["MCP · skills · memory · report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"Bash / HTTP fully traced"| PROXY
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

| Lapisan | Tanggung jawab |
| --- | --- |
| **Frontend** | Export statis Next.js yang disematkan via `go:embed`; tugas, aset, graf eksplorasi dan cakupan, traffic, chat human-in-the-loop |
| **server** | Routing `net/http`, autentikasi JWT, SSE; `Manager` mengelola task, engine, dan store DB |
| **engine** | Satu `plannerLoop` + N goroutine worker per task; klaim intent, timeout/pause/drain |
| **agent** | goals / planner / worker / mainagent; `ToolSet` mengekspos dual graph sebagai tool LLM |
| **db** | Persistensi PostgreSQL (pgx); schema tertanam dan migration bernomor yang diterapkan saat startup |
| **Pendukung** | Proxy MITM perekam, gerbang persetujuan, pengayaan async, MCP/skills/memory/report |

Untuk peta level kode (alur eksekusi, batas kepercayaan, keputusan) lihat
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); untuk startup, prioritas konfigurasi,
backup, dan rotasi kunci lihat [docs/OPS.md](docs/OPS.md).

---

## Keamanan

Laporkan kerentanan secara privat melalui GitHub Security Advisories; lihat
[SECURITY.md](SECURITY.md).

Sifat keamanan operasional:

- **Secrets at rest**: Kunci LLM/proxy/header gateway, lingkungan MCP, kredensial task, konfigurasi notifikasi,
  token bot chat,
  kunci pencarian, proxy, spesifikasi eksekusi custom tool, aturan rewrite capture-proxy, dan snapshot bukti traffic
  dienkripsi
  dengan AES-256-GCM menggunakan `keys/secret.key` (atau `ARTEX_SECRET_KEY`). ARTEX menolak untuk dimulai ketika
  data terenkripsi ada dan tidak ada kunci yang dapat digunakan.
- **Klaim pertama kali dijalankan**: `/setup` memerlukan token satu kali yang dicetak saat startup; UI
  terikat ke
  `127.0.0.1` secara default.
- **Perlindungan login**: 10 percobaan per menit per IP klien, dengan `ARTEX_TRUSTED_PROXIES` untuk
  atribusi klien yang benar di balik reverse proxy.
- **Output tool yang tidak tepercaya**: dibingkai sebagai data untuk setiap agent secara default (batas prompt-injection).
- **Integritas rilis**: Checksum SHA-256, SBOM CycloneDX, dan atestasi provenance build GitHub untuk
  arsip rilis.

---

## Tentang proyek ini

Repositori ini adalah lanjutan komunitas ARTEX yang dipelihara secara aktif, yang awalnya oleh [Autumn-27](https://github.com/Autumn-27). Proyek ini berbeda dari aslinya dengan fitur dan perbaikan sendiri, yang dicatat dalam [CHANGELOG.md](CHANGELOG.md), di bawah lisensi AGPL-3.0 yang sama. Repositori asli tidak lagi publik, jadi tautannya mengarah ke profil penulis.

---

## Referensi dan karya sebelumnya

- [Cairn](https://github.com/oritera/Cairn)
- UI detail persetujuan terinspirasi oleh [AegisHook](https://github.com/RuoJi6/AegisHook)

---

## Lisensi dan penafian

### Lisensi open source

Proyek ini dilisensikan di bawah **GNU Affero General Public License v3.0 (AGPL-3.0)**; lihat file
[LICENSE](LICENSE) untuk syarat lengkap.

Siapa pun dapat menggunakan, memodifikasi, dan mendistribusikan proyek ini, tetapi **karya turunan juga harus di-open-source-kan
di bawah AGPL-3.0**; khususnya, **jika Anda memodifikasi proyek ini dan menyediakannya kepada pengguna melalui
jaringan (misalnya sebagai layanan online), Anda harus menyediakan kode sumber lengkap yang sesuai
kepada pengguna tersebut**.

> **Penting**: lisensi open source tidak membatasi cara perangkat lunak digunakan. Pembatasan penggunaan
> dan penafian di bawah ini adalah syarat tambahan dari maintainer.

**ARTEX adalah tool keamanan ofensif. Gunakan hanya terhadap sistem yang Anda miliki, atau yang Anda
secara eksplisit diizinkan untuk uji (lab Anda sendiri, aset organisasi Anda, atau target program bug bounty /
pengungkapan kerentanan dalam scope dan rules of engagement yang diterbitkan program tersebut).
Setiap penggunaan tanpa izin melanggar syarat ini.**

### Penggunaan yang diizinkan

- Baca, pelajari, dan teliti kode sumber proyek ini;
- Jalankan terhadap sistem yang Anda miliki atau di lingkungan lab terisolasi;
- Jalankan terhadap target bug bounty / pengungkapan kerentanan yang diizinkan, dalam scope dan rules of engagement
  yang diterbitkan;
- Riset akademik dan peninjauan kode.

### Tindakan yang dilarang

- Memindai, menguji, mengeksploitasi, atau menyerang situs web, layanan online, atau sistem berjaringan
  apa pun tanpa izin eksplisit pemiliknya;
- Menguji di luar scope yang diterbitkan program, atau melanggar rules of engagement-nya;
- Intrusi ilegal, pencurian data, pemerasan, denial of service, atau aktivitas destruktif atau kriminal
  apa pun;
- Penggunaan apa pun yang melanggar hukum dan peraturan di negara atau wilayah Anda.

### Tanggung jawab kepatuhan

Pengguna harus mematuhi semua hukum dan peraturan di negara atau wilayahnya mengenai keamanan siber,
perlindungan data, dan kejahatan komputer. **Semua liabilitas hukum dan konsekuensi yang timbul dari penggunaan
tool ini ditanggung oleh pengguna.**

### Penafian

Proyek ini disediakan "sebagaimana adanya", tanpa garansi tersurat maupun tersirat apa pun. Penulis dan
kontributor tidak bertanggung jawab atas kerugian langsung maupun tidak langsung, kehilangan data, kerusakan sistem, atau
sengketa hukum yang disebabkan oleh penggunaan tool ini (baik digunakan dengan benar maupun tidak). **Mengunduh, menginstal, atau
menggunakan proyek ini berarti Anda telah membaca, memahami, dan menyetujui semua syarat di atas.**

## Sandbox kontainer (`ARTEX_SANDBOX=required` secara default)

> **Perubahan yang memecah kompatibilitas:** `ARTEX_SANDBOX` secara default adalah `required`. Perintah agent
> (`Bash`, shell, tool command/script kustom) dijalankan di dalam container `artex-worker` sekali pakai per task
> melalui `artex-runner`, bukan pada container panel.
> Jika `artex-runner` tidak tersedia, ARTEX menolak memulai task dan menjeda
> task yang berjalan tanpa fallback lokal. Untuk secara eksplisit memilih keluar untuk
> pengembangan lokal, atur `ARTEX_SANDBOX=off` (mencetak banner startup yang mencolok dan menulis
> `sandbox=off` ke log event setiap task).

Layanan runner, worker, dan proxy adalah bagian dari `docker-compose.yml` dan
file compose GHCR. `install.sh` dan `update.sh` menghasilkan `ARTEX_RUNNER_TOKEN` dan
membangun ketiga image:

```bash
./install.sh          # first install
./update.sh           # existing checkout
```

Manual, dari checkout sumber:

```bash
# Put ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32) in .env once.
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

Dari image yang diterbitkan:

```bash
# ARTEX_RUNNER_TOKEN must be set in .env.
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

`docker-compose.sandbox.yml` tetap ada sebagai overlay kompatibilitas untuk perintah
yang sudah ada; file ini tidak lagi diperlukan.

Lihat [`docs/SANDBOX.md`](docs/SANDBOX.md) untuk API runner, jaringan internal
per task, proxy allowlist egress HTTP/SOCKS5, dan batas keamanan.
