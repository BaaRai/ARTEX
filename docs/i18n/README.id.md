<div align="center">

<img src="../../web/public/logo.svg" width="84" alt="ARTEX logo" />

# ARTEX

[English](../../README.md) · [Bahasa Indonesia](README.id.md) · [Deutsch](README.de.md) · [简体中文](README.zh-CN.md)

**Uji penetrasi otonom yang menyimpan buktinya.**

Keamanan ofensif multi-agent yang di-host sendiri. Planner mengeksplorasi, worker menjalankan tool sungguhan,
dan setiap temuan tetap terikat pada aset dan lalu lintas HTTP yang membuktikannya.

[![Release](https://badgen.net/github/release/BaaRai/ARTEX?label=release&color=6b34db)](https://github.com/BaaRai/ARTEX/releases)
[![Downloads](https://img.shields.io/github/downloads/BaaRai/ARTEX/total?color=6b34db)](https://github.com/BaaRai/ARTEX/releases)
[![License](https://img.shields.io/github/license/BaaRai/ARTEX?color=6b34db)](../../LICENSE)
[![X](../../web/public/x-badge.svg)](https://x.com/racem_m3lm)
[![CI](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/BaaRai/ARTEX?color=6b34db)](../../go.mod)
[![Discord](https://img.shields.io/badge/Discord-join%20the%20server-5865F2?logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh)

[Mulai cepat](#mulai-cepat) · [Panduan instalasi](../../INSTALL.md) · [Tangkapan layar](#tangkapan-layar) · [Cara kerja](#cara-kerja) · [Instalasi](#instalasi) · [Konfigurasi](#konfigurasi) · [Keamanan](../../SECURITY.md)

[![Join us on Discord](https://img.shields.io/badge/JOIN%20US%20ON-DISCORD-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh) [![Follow me on X](../../web/public/x-badge-big.svg)](https://x.com/racem_m3lm)

</div>

---

> Terjemahan bahasa Indonesia dari [README.md](../../README.md). Versi bahasa Inggris adalah rujukan resmi jika ada perbedaan.

ARTEX adalah platform uji penetrasi yang di-host sendiri dan digerakkan LLM. Ini bukan wrapper chat di atas
scanner: planner memecah tujuan menjadi intent, worker mengeksekusinya dengan tool sungguhan, dan
hasilnya ditulis kembali ke **dua graf yang saling terhubung**: satu untuk apa yang kamu ketahui tentang target, satu
untuk bagaimana pengujian berjalan. Setiap temuan dapat membawa request dan response yang tertangkap yang
menjustifikasinya, dan setiap aksi otonom melewati aturan scope, gerbang persetujuan, dan anggaran.

- **Ia mengeksplorasi, bukan mengobrol.** Dekomposisi tujuan, dispatch intent, eksekusi worker, dan
  write-back membentuk loop tertutup yang terus maju sampai tujuan terbukti.
- **Dua graf, satu jejak audit.** Graf aset bersama menyatakan *apa yang ada*; graf eksplorasi
  per tugas menyatakan *apa yang dicoba, apa yang dihasilkan, dan mengapa*. Anchor menghubungkan keduanya.
- **Temuan dengan bukti.** Proxy MITM perekam dan ekstensi browser menangkap lalu lintas sungguhan;
  temuan, kutipan bukti, dan retest terikat pada request/response yang tepat.
- **Otonomi dengan rem.** Persetujuan human-in-the-loop, aturan argv-prefix, gerbang scope/deny,
  anggaran token dan turn, governor kebisingan target, dan framing prompt-injection pada output tool.
- **Self-hosted dan agnostik model.** Satu binary Go dengan UI Next.js tertanam, PostgreSQL,
  endpoint Anthropic/OpenAI-compatible milikmu, atau Ollama lokal.

---

> **Baru pertama kali menginstal ARTEX?** [INSTALL.md](../../INSTALL.md) berisi setup Docker tiga perintah,
> login pertama dengan setup token, dan perbaikan untuk error instalasi yang paling umum.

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
membuatnya per tugas dari Docker socket, dan `docker compose up -d --build` biasa
tidak membangunnya, sehingga tugas pertama dari instalasi baru akan gagal dengan
`No such image: artex-egress-proxy:local` (#900).

Buka **http://localhost:8787**. Pada kunjungan pertama `/setup` meminta setup token sekali pakai
yang dicetak saat startup:

```bash
docker compose logs artex | grep "Setup token"
```

> **Di Docker Desktop untuk Windows atau macOS**, tambahkan overlay Desktop agar isolasi agent tetap terjaga:
> jalankan dua perintah build di atas, lalu mulai dengan
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d`. Tanpa itu,
> container `artex` crash-loop pada self-test isolasi. Lihat
> [Docker Desktop di Windows dan macOS](#docker-desktop-di-windows-dan-macos).

> Image rilis multi-arch (`linux/amd64`, `linux/arm64`) dipublikasikan ke GitHub Container
> Registry di `ghcr.io/baarai/artex`; `0.7.1` dan setelahnya bisa di-pull tanpa autentikasi. Untuk menarik
> image siap pakai dan semua jalur instalasi lainnya (skrip, binary, sumber, arsip rilis),
> lihat [Instalasi](#instalasi).

---

## Worker multi-provider

Di **System → LLM**, konfigurasikan profil yang ingin kamu gunakan. Di **System → Settings**,
atur jumlah worker konkuren minimal **2** sebelum memulai tugas (jumlah itu
berlaku untuk tugas yang dimulai setelahnya). Di **System → Agents → Worker**, biarkan
model diset mengikuti tugas; model Worker yang tetap lebih diutamakan daripada rotasi.

Saat membuat tugas, pilih kedua profil di **LLM config chain**, atur
urutannya, dan aktifkan **Enable multi-LLM worker rotation**. Untuk tugas yang sudah ada, buka
kontrol konfigurasi LLM-nya, ubah switch atau urutan profil, lalu simpan.

Rotasi menetapkan intent worker berturut-turut A, B, A, B, tanpa memandang urutan
selesai. Intent terpisah dapat berjalan bersamaan pada provider berbeda; setiap intent
mempertahankan provider pilihannya kecuali terjadi failover. Planner dan peran lain yang tidak terikat
tetap menggunakan profil tugas saat ini. Mematikan rotasi mengembalikan failover
berurutan di tingkat tugas. Rotasi melewati provider yang dikecualikan, sehingga intent baru
dibagi merata di antara provider yang tersisa. Intent yang sudah ditetapkan ke suatu provider
saat provider itu dikecualikan beralih ke profil tugas saat ini alih-alih mencobanya lagi.
Menyimpan chain mereset status kegagalan, dan semua provider kembali mendapat giliran.
Perubahan tidak mengganggu panggilan yang sedang berjalan. Kursor rotasi mulai lagi setelah
server restart dan menyimpan chain tidak meresetnya; urutan profil dan switch tetap
tersimpan.

API pembuatan tugas dan `PUT /api/tasks/{id}/llm` menerima `llm_rotate: true` bersama
`llm_profile_ids` yang berurutan. Menghilangkan `llm_rotate` pada update mempertahankan nilainya.

## Tangkapan layar

| Tugas | Temuan |
| :---: | :---: |
| ![Tasks](../../screenshots/tasks.png) | ![Findings](../../screenshots/findings.png) |

| Eksekusi tugas: sesi dan tool call | Graf eksplorasi |
| :---: | :---: |
| ![Execution](../../screenshots/sessions.png) | ![Exploration graph](../../screenshots/graph.png) |

| Graf cakupan aset | Perekaman lalu lintas |
| :---: | :---: |
| ![Asset coverage graph](../../screenshots/assets_test.png) | ![Traffic](../../screenshots/traffic.png) |

| Chat human-in-the-loop | Persetujuan intersepsi |
| :---: | :---: |
| ![Chat](../../screenshots/chat.png) | ![Interception](../../screenshots/intercept.png) |

<details>
<summary>Tangkapan layar lainnya (aset, agent, LLM, log)</summary>

| Aset | Manajemen agent |
| :---: | :---: |
| ![Assets](../../screenshots/assets.png) | ![Agent](../../screenshots/agents.png) |

| Konfigurasi LLM | Log backend |
| :---: | :---: |
| ![LLM](../../screenshots/llm.png) | ![Logs](../../screenshots/logs.png) |

</details>

---

## Cara kerja

### Arsitektur dua graf: graf eksplorasi dan graf aset

ARTEX memisahkan *apa tujuannya* dari *sejauh mana pengujian berjalan* ke dalam dua graf
independen yang dihubungkan anchor:

- **Graf aset (dibagi antar tugas).** Satu sumber kebenaran untuk `root_domain / subdomain / ip /
  service / app / endpoint`, dimiliki oleh company. Relasi parent-child dan kunci deduplikasi
  dihitung oleh program; agent hanya mengirim observasi mentah.
- **Graf eksplorasi (per tugas).** Penalaran dan progres tugas: node `goal / intent / fact /
  finding / hint` yang dihubungkan edge `spawns / derived_from / yields / proves` menjadi rantai
  lineage.
- **Anchor menghubungkan keduanya.** `exploration_anchors(node_id, asset_id)` mengikat intent, fact, dan finding
  ke aset konkret: aset mana yang disentuh suatu arah, dan intent mana yang menguji aset tertentu.
  Ini juga menggerakkan **cakupan pengujian aset** dan graf cakupan.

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

**Planner** membaca graf eksplorasi, menilai tujuan, dan mengirim intent hanya ketika ada
arah yang belum tercakup; **worker** mengklaim satu intent, mengeksekusinya, menulis aset/fakta/temuan
kembali ke kedua graf, lalu berhenti.

### Siklus engine

Engine digerakkan event: setiap perubahan graf membangunkan planner, worker mengklaim dan mengeksekusi intent,
write-back memicu putaran berikutnya, sampai `prove_goal` menutup tugas.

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

### Rantai serangan yang bertahan lama, memori worker yang dibagi

Rantai serangan sungguhan bersifat multi-langkah dan berurutan (temukan injeksi → dapatkan kredensial →
bergerak lateral). Planner menyimpan **todolist per tugas yang bertahan antar wake-up**: ia mencatat
rantai sekali, lalu mengirim langkah berikutnya hanya ketika prasyaratnya terpenuhi oleh fakta.

Worker juga dapat **mencari jejak eksekusi satu sama lain** (`search_all_worker_traces`,
`list_worker_traces`, `get_worker_trace`). Observasi yang tidak pernah menjadi fakta formal (pesan
error, potongan response, parameter tersembunyi) tetap dapat dipakai ulang oleh worker berikutnya, sementara setiap
worker tetap terbatas pada intent yang diklaimnya.

---

## Fitur

### Bukti, bukan log chat

- **Proxy MITM perekam** (`:8788`) dengan CA yang di-generate: setiap panggilan tool Bash/HTTP ditrace, dan
  bukti request/response dapat diikat ke temuan. Dalam mode sandbox, lalu lintas HTTP(S) worker yang lewat proxy
  juga direkam: egress proxy tugas memeriksa setiap request terhadap scope tugas, lalu
  menyerahkannya ke proxy perekam ([docs/SANDBOX.md](../SANDBOX.md#traffic-capture-of-worker-commands)).
- **Ekstensi browser** (`extension/`) untuk target terautentikasi: login sekali (captcha, email OTP,
  2FA termasuk), tangkap sesi, dan request/response masuk ke traffic store yang sama.

  <details>
  <summary>Menggunakan ekstensi traffic capture</summary>

  - Muat ekstensi unpacked dari `extension/` (Chrome/Edge: Developer Mode → Load unpacked);
  - Di popup, atur URL dan token ARTEX, lalu tekan **Start capture** pada tab yang sedang kamu
    jelajahi;
  - Gunakan situs seperti biasa; request/response teks dikirim berbatch ke `POST /api/traffic/ingest`
    (terautentikasi) di server ARTEX yang dikonfigurasi. Body binary (gambar, font) dilewati,
    body dipotong pada 256 KiB, batch dibatasi 50 entri;
  - Request yang direkam dapat memuat data sesi. Rekam hanya tab yang dimaksud dan tekan
    **Stop** setelah selesai, meskipun Traffic capture dinonaktifkan di pengaturan Sistem.

  </details>
- **Browser bersama opt-in dengan live view dan take-over** (Function → Browser): nonaktif secara default
  (setiap run agent meluncurkan browser headless privatnya sendiri). Aktifkan dengan `-shared-browser` atau
  `ARTEX_SHARED_BROWSER=true` untuk melihat browser secara live dan menangani CAPTCHA, kode email/SMS, 2FA,
  atau login. Tidak ada flag stealth anti-bot (`AutomationControlled` atau penulisan ulang user-agent `HeadlessChrome`)
  yang diterapkan: ketika tantangan verifikasi manusia muncul, tool yang beraksi ditolak dan agent menyerahkan
  diri via `ask_operator`; tekan **Take over**, selesaikan di tampilan, lalu **Hand back** agar agent
  melanjutkan di tab yang sama (lock operator yang idle atau hold `ask_operator` kedaluwarsa otomatis setelah
  `-shared-browser-lock-timeout` / `ARTEX_SHARED_BROWSER_LOCK_TIMEOUT`, default `15m`). Secara default
  browser bersama berjalan headless. Agar operator bisa menyelesaikan login interaktif yang butuh jendela
  browser sungguhan (MFA, SSO, WebAuthn, widget anti-automation), jalankan ARTEX dengan
  `-shared-browser-headed` atau `ARTEX_BROWSER_HEADED=true` dan sediakan `DISPLAY` di host server
  (mount socket X, atau sidecar Xvfb + VNC/noVNC). Mode headed gagal saat start jika `DISPLAY`
  kosong alih-alih jatuh ke headless. Jendela native berada di luar hold take-over ARTEX:
  input di jendela itu tidak memperbarui hold, dan Hand back tidak menutup jendela. Gunakan kontrol
  Take over web ketika agent harus tetap berhenti selama interaksi native. Profil diisolasi per tugas atau
  sesi chat di bawah `<data>/browser-profiles/<scope>`, CDP diisolasi lewat
  `--remote-debugging-pipe` (Unix) di balik proxy server per-run yang diautentikasi token sehingga `Bash`
  milik agent tidak bisa mengendalikan Chromium secara langsung, dan traffic capture hanya mempercayai pin SPKI
  CA perekam ARTEX alih-alih mematikan verifikasi sertifikat. Risiko residual: karena Playwright MCP berjalan
  di bawah UID executor yang sama dengan `Bash` agent, token per-run dalam argv `--cdp-endpoint` Playwright
  MCP dapat dibaca oleh proses agent dengan UID yang sama selama run aktif; token dicabut segera saat run
  berakhir, Chromium tidak mengikat port TCP apa pun di Unix, dan proxy CDP server menegakkan hold operator
  serta lease aktif pada setiap request HTTP dan pesan WebSocket sehingga take-over operator tidak bisa
  dilewati. Keterbatasan yang diketahui: di Linux browser bersama, seperti Playwright MCP dan `playwright-cli`,
  menjalankan Chromium dengan `--no-sandbox`. Image tidak memiliki helper sandbox setuid (bit setuid dihapus
  dan panel berjalan dengan `no-new-privileges`), dan profil seccomp default Docker tidak memberi executor
  user namespace. Exploit renderer karenanya hanya dibatasi oleh container dan uid executor, yang dapat
  membaca transkrip dan workspace setiap tugas: buka hanya halaman yang siap kamu ekspos untuk itu, dan
  jaga image tetap mutakhir dengan rilis keamanan Chromium.
- **Temuan terverifikasi**: temuan membawa level POE, status verifikasi dan catatan; temuan
  `verified` hanya jika didukung proof/response yang terikat dan kutipan bukti verbatim. Body
  gzip/deflate didekode sebelum pengecekan kutipan. Tabel temuan mendukung update status massal, dan
  laporan serta ekspor menampilkan kekuatan bukti setiap temuan di samping statusnya.
- **Replay lalu lintas**: buka exchange yang tertangkap dan replay request yang terekam (method, URL,
  header dan body tersimpan) dari detail lalu lintas; replay tetap nonaktif selama hanya preview body
  yang dimuat.
- **Loop retest kerentanan**: agent `retester` khusus menjalankan ulang temuan dengan versi/kondisi
  tetap opsional, mencatat `Still reproducible / Fixed / Cannot confirm`, dan dapat memindahkan
  temuan ke `Fixed` secara otomatis. Bukti asli dan laporan dipertahankan.
- **Laporan dan ekspor**: temuan, bukti dan arsip tugas, dengan snapshot lalu lintas disimpan
  terenkripsi at rest.

### Kontrol tanpa memperlambat

- **Gerbang intersepsi**: setiap panggilan tool dapat memerlukan persetujuan manusia, dengan aturan
  berdasarkan `string`, `regex` atau **argv prefix**. Aturan argv adalah array JSON berisi 1 sampai 8 token
  (khusus Bash, misalnya `["git","push"]`); ia hanya cocok untuk satu perintah sederhana yang prefix
  hasil parse-nya persis sama dengan pola. Pipe, list, redirection, prefix assignment, subshell, background
  job, program wrapper dan substitusi perintah/parameter tidak cocok; flag diabaikan secara konstruksi
  (`["git","push"]` mencakup `git push --force`, tetapi `git -C /repo push` tidak cocok apa pun). Setiap
  persetujuan mencatat siapa yang memutuskan: `human`, `rule`, `model`, `system` atau `turbo`.
- **Gerbang scope dan target**: baris scope menentukan penyebut cakupan; aset di luar scope yang
  dideklarasikan tidak dieksplorasi. Gerbang target (aktif secara default untuk tugas dengan company yang
  tertaut atau aturan aset, nonaktif jika tidak; diatur saat pembuatan atau dari overview tugas) dapat
  menolak target yang dideklarasikan tetapi belum disetujui. Ia mengatur target yang dideklarasikan
  panggilan tool, bukan socket worker dalam sandbox, yang ditentukan oleh egress list sandbox. Setiap
  perubahan dicatat di riwayat aktivitas tugas beserta operator, alamat klien, dan pengaturan sebelum dan
  sesudahnya.
- **Mode Turbo**: switch per tugas, diatur saat pembuatan atau dari overview tugas. Secara default
  aktif untuk tugas yang dibuat di web UI atau dengan `POST /api/tasks`; untuk meninjau permintaan
  sendiri, nonaktifkan di formulir atau kirim `"turbo": false`. Pengecualiannya MCP server bawaan:
  `artex_create_task` membiarkannya nonaktif kecuali panggilan mengirim `turbo: true`.
  Selama aktif, permintaan persetujuan tugas itu (persetujuan target dan intersepsi) diterima
  otomatis alih-alih menunggu operator. Masing-masing melewati keputusan yang sama dengan klik operator
  dan dicatat dengan `decided_by: turbo`; persetujuan target mem-pin alamat untuk tugas, seperti klik,
  dan tidak membuat aturan atau pengecualian. Turbo bukan switch gerbang target: gerbang tetap aktif,
  target atau panggilan yang ditolak aturan block atau deny tetap ditolak, dan egress sandbox,
  pengecualian platform serta kontrol jaringan lainnya tidak berubah. Turbo menyetujui entri Task Scope
  hanya jika berada di dalam scope yang disetujui operator: subdomain dari domain yang disetujui, alamat
  atau range di dalam range yang disetujui, company yang diberikan operator. Apa pun selain itu yang
  diminta agent menunggu operator, karena agent membaca konten yang dikendalikan target dan tidak boleh
  melebarkan scope engagement sendirian. Dua jenis permintaan tetap menunggu operator: persetujuan
  perintah yang cocok atau mungkin cocok dengan aturan deny (permintaan itu mewakili aturan deny, atau
  mengalahkannya), dan persetujuan bawaan untuk perubahan persisten (custom tool, MCP server, skill).
  Mematikan Turbo menghentikan keputusan otomatis berikutnya; keputusan yang sudah tercatat dan pin-nya
  tetap ada sampai dicabut. Setiap switch dicatat di riwayat aktivitas tugas seperti perubahan gerbang.
- **Anggaran**: `ARTEX_TASK_BUDGET_TOKENS` / `ARTEX_TASK_BUDGET_TURNS` membatasi satu tugas penuh
  (planner dan worker); `ARTEX_INTENT_BUDGET_TOKENS` / `ARTEX_INTENT_BUDGET_TURNS` membatasi satu run
  worker. Mendekati batas, tugas masuk wrap-up paksa; worker tidak dimulai jika sisa anggaran tidak
  menutupinya. Satu putaran planner normal hanya dimulai jika sisa anggaran menutup estimasi planner
  dan worker berikutnya; melewati anggaran tugas plus reserve, penilaian tujuan final dilewati, sehingga
  tugas yang over-budget tidak bisa membelanjakan lebih. Belanja yang sudah ada di `llm_usage` dipulihkan
  setelah restart. Tugas yang sudah berada di reserve wrap-up hanya menyisakan reserve itu, sehingga run
  yang dihidupkan kembali wrap-up alih-alih memulai worker lain. Estimasi biaya per worker dimulai lagi
  dari default (50.000 token dan 10 turn) sampai ada worker yang selesai di proses ini.
- **Governor kebisingan**: `ARTEX_NOISE_PROFILE=quiet|balanced|aggressive` mengatur laju request
  yang dikirim ARTEX ke target (rate per host, burst, batas in-flight, jitter, backoff pada 429/503,
  caching GET singkat). Dengan profil aktif, agent juga menerima flag low-and-slow untuk scanner
  yang terpasang.
- **Batas output tidak tepercaya (aktif secara default)**: hasil tool dibingkai di antara marker
  bertag nonce agar model memperlakukannya sebagai data, bukan instruksi. Nonaktifkan dengan
  `ARTEX_UNTRUSTED_BOUNDARY=0`.

### Aset dan cakupan

- **Ledger cakupan dan graf cakupan force-directed**: aset dalam scope disorot sebagai teruji atau
  belum teruji, dengan intent, fakta dan temuan tertaut per node.
- **Graf aset ber-scope company**: dibagi antar tugas, dideduplikasi oleh program, dengan
  containment domain → subdomain → service → endpoint.
- **Sinkronisasi ScopeSentry**: tarik data aset dari instance
  [ScopeSentry](https://github.com/Autumn-27/ScopeSentry) per project atau task, digabung berdasarkan
  scope company ke dalam graf aset untuk dieksplorasi agent.

  <details>
  <summary>Sinkronisasi dari ScopeSentry</summary>

  - Di halaman **Asset Sync**, masukkan alamat ScopeSentry dan API key;
  - Pilih target dan tipe aset berdasarkan **project** atau **task** (domain / subdomain / IP /
    port / situs / endpoint…);
  - Import: baris digabung berdasarkan scope aset company dan menjadi bagian dari graf aset.

  </details>
- **Kategori tugas, template, relasi dan arsip** untuk engagement yang dapat diulang.

### Platform

- **Profil LLM dengan failover**: Anthropic, OpenAI, relay OpenAI-compatible dan Ollama tanpa key;
  beberapa profil per tugas dengan failover otomatis.
- **Akuntansi token**: penggunaan per tugas dan per sesi, baca/tulis cache, dan tampilan catatan LLM
  untuk setiap panggilan.
- **MCP server, skill, memori dan workspace**: perluas agent dengan tool remote dan materi
  prompt/playbook yang dapat dipakai ulang.
- **Analisis statis Ghidra opsional**: sidecar self-hosted memberi agent tool `ghidra_*` untuk
  mendekompilasi fungsi, mengekstrak string dan memeringkat attack surface pada binary native; lihat
  [`docs/ghidra.md`](../ghidra.md).
- **Web search**: tool pencarian agent menggunakan backend Brave, Tavily atau Keenable opt-in,
  dikonfigurasi di **System → Settings** dengan key terenkripsi at rest; pencarian juga dapat keluar
  lewat proxy-nya sendiri.
- **Satu binary**: UI Next.js tertanam dengan `go:embed`; PostgreSQL adalah satu-satunya dependensi
  eksternal.

---

## Instalasi

> Membutuhkan **PostgreSQL**; eksplorasi membutuhkan **LLM** (`ANTHROPIC_API_KEY` atau
> `OPENAI_API_KEY`, juga dapat dikonfigurasi di UI).

### Opsi 1: skrip instalasi sekali klik (disarankan)

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

Skrip mendeteksi atau menginstal Docker, lalu menawarkan **① all-Docker** (menulis `.env`, membangun
image panel, runner dan sandbox, menjalankan stack) atau **② local build and run** (membuat
`config.json`, membangun binary dengan UI tertanam, menjalankannya).

Buka **http://localhost:8787**; `/setup` meminta setup token sekali pakai yang dicetak saat startup
(`docker compose logs artex | grep "Setup token"`).

UI mendengarkan di `127.0.0.1` secara default. Untuk mengaksesnya dari mesin lain (atau dari Windows
saat ARTEX berjalan di dalam WSL), set `ARTEX_BIND_ADDR=0.0.0.0` di `.env` (setup token tetap
melindungi klaim first-run), atau pertahankan loopback dan gunakan reverse proxy atau SSH tunnel.

### Opsi 2: Docker (build dari checkout Compose atau image GHCR siap pakai)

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

Kedua perintah build diperlukan: `artex-worker` dan `artex-egress-proxy` adalah layanan
build-only yang dibuat runner per tugas, dan `docker compose up -d --build` biasa melewatinya
(tugas pertama lalu gagal dengan `No such image: artex-egress-proxy:local`, #900).

Build dari checkout membutuhkan plugin Docker **buildx** (BuildKit). Docker Desktop dan
get.docker.com menyertakannya; paket distro dan docker CLI Homebrew (Colima) mungkin tidak. Jika
`docker buildx version` gagal, instal `docker-buildx-plugin` atau `docker-buildx`, atau di macOS
`brew install docker-buildx`. Tanpa itu build berhenti di stage pertama dengan
`failed to parse platform`.

Workflow rilis memublikasikan image multi-arch (`linux/amd64`, `linux/arm64`) ke GitHub
Container Registry pada setiap tag `v*`, dengan tag `:latest`, `:v<version>`, dan `:<version>`.
`0.7.1` sudah terbit dan `docker pull` di bawah berfungsi tanpa kredensial GHCR; workflow rilis
memverifikasi bahwa setiap image yang diterbitkan bisa di-pull secara anonim dan menggagalkan job
jika tidak.

Container standalone membutuhkan database PostgreSQL yang sudah ada dan dapat dijangkau dari
container. Set variabel `ARTEX_PG_*` di bawah. Contoh menggunakan `host.docker.internal` milik
Docker Desktop untuk menjangkau PostgreSQL di host. Pada Docker Engine Linux native, tambahkan
`--add-host=host.docker.internal:host-gateway` ke `docker run` untuk database di host, atau gunakan
hostname database server yang dapat dijangkau.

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

Di `docker-compose.yml` dan `docker-compose.ghcr.yml`, `POSTGRES_PASSWORD` diteruskan ke ARTEX
sebagai variabelnya sendiri. Server melakukan percent-encode ke connection URL, sehingga password
boleh berisi `/`, `?`, `%`, `@`, `:` atau spasi. Di `.env`, kutip nilai yang berisi `#`, dan tulis
`$$` untuk `$` literal. Variabel `ARTEX_PG_*` menerima password mentah; kutip di shell.

Image mencakup toolchain scanner (`nmap`, `nuclei`, `httpx`, `katana`, `ffuf`, `dalfox`,
`sqlmap`, `ripgrep`, `curl`, `npm`, …), template nuclei yang sudah tertanam
(`$NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates`), wordlist ffuf bawaan
(`$WORDLISTS_DIR=/opt/wordlists`: `common.txt`, `api.txt`, `subdomains.txt`,
`params.txt` — lihat `wordlists/README.md`; set upstream yang lebih besar via
`wordlists/fetch-seclists.sh`) dan `/app/skills` bawaan. File Compose GHCR di bawah
mempersist `./keys` dan `./data`; ia tidak me-mount direktori `skills/` host, sehingga skill
bawaan image yang digunakan.

#### Stack Compose dari image siap pakai

`docker-compose.ghcr.yml` menjalankan stack ARTEX + PostgreSQL yang sama dari image rilis, tanpa
build dari checkout. Ia mem-pin `0.7.3` kecuali ditimpa `ARTEX_IMAGE_TAG`. Unduh file dan
`.env.example` untuk instalasi awal:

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

Sebelum upgrade image, gabungkan perubahan dari `docker-compose.ghcr.yml` rilis target ke salinan
lokalmu. Pertahankan `.env` dan override lokalmu. Untuk Landlock, environment `artex-runner`
membutuhkan `ARTEX_LANDLOCK: ${ARTEX_LANDLOCK:-enforce}`. Menarik image saja tidak mengubah file
Compose lama. Log startup runner menampilkan mode yang dikonfigurasi.
[Hasil interaktif](../LANDLOCK.md#interactive-sessions) mencakup `landlock_warning` ketika worker
melaporkan penegakan yang degradasi. Set `ARTEX_LANDLOCK=required` jika worker harus menolak
berjalan tanpa Landlock.

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
# --profile build-only also updates artex-worker and artex-egress-proxy, which the
# runner starts per task; a plain pull leaves the old sandbox images in place.
docker compose -f docker-compose.ghcr.yml up -d
```

`ARTEX_IMAGE_TAG` default-nya `0.7.3` di `docker-compose.ghcr.yml`; set ke tag yang sudah terbit
(misalnya `ARTEX_IMAGE_TAG=0.7.3`) untuk pin eksplisit, atau `latest` untuk mengikuti yang terbaru.
Untuk skill kustom, salin ke direktori host dan tambahkan `- ./skills:/app/skills` ke volume
`artex`, yang menimpa `/app/skills` bawaan.

#### Docker Desktop di Windows dan macOS

Docker Desktop menjalankan container di dalam VM Linux dan menyajikan direktori host `./data`,
`./keys` dan `./skills` proyek ke container sebagai bind mount yang tidak bisa dikunci server.
Self-test isolasi agent (privilege drop yang fail-closed) lalu menolak start, sehingga container
`artex` crash-loop saat startup dengan `self-test failed ... Bash can create files in /app/data`.
Saat startup server berjalan sebagai root dan melakukan `chown`/`chmod` pada path tersebut agar
executor agent uid-10001 tidak bisa menulis ke sana; di Docker Desktop itu tidak bisa: Windows/WSL
memaksa bind mount world-writable (`0777`) dan mengabaikan `chown`/`chmod`, sementara macOS
menyajikannya sebagai filesystem `fakeowner` yang melaporkan `root:root 0755` di dalam container
tetapi tidak menegakkannya, sehingga uid 10001 tetap bisa membuat file. (Itu juga sebabnya
workaround `chmod -R go-w` membantu di WSL tetapi tidak berpengaruh di Mac.)

Lapisi `docker-compose.desktop.yml` di atas file dasar untuk menukar ketiga bind mount host itu
dengan named volume yang dikelola Docker, yang berada di filesystem VM itu sendiri tempat
pengerasan permission server berlaku, sehingga isolasi tetap **aktif** (tanpa
`-dev-insecure-no-isolation`):

Jika kamu memigrasikan **deployment bind-mount yang sudah ada** yang database Postgres-nya sudah
menyimpan secret terenkripsi, isi named volume `keys` dan `data` **sebelum `up` pertama** (atau set
`ARTEX_SECRET_KEY`), jika tidak ARTEX akan menolak start terhadap database dengan secret tersegel
dan volume `keys` kosong:

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml create artex
docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./keys/. artex:/app/keys
docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./data/. artex:/app/data
```

Lalu jalankan stack:

```bash
# From this checkout — the build-only sandbox images need an explicit build (#900):
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
# or, from the prebuilt image (use -f docker-compose.ghcr.yml in the migration commands above too):
docker compose -f docker-compose.ghcr.yml -f docker-compose.desktop.yml up -d
```

Gunakan pasangan `-f` yang sama untuk setiap perintah `docker compose` berikutnya (`logs`,
`up -d artex`, `down`, `cp`): `-f docker-compose.yml -f docker-compose.desktop.yml` untuk build
lokal, atau `-f docker-compose.ghcr.yml -f docker-compose.desktop.yml` saat menjalankan image GHCR
siap pakai. Named volume bertahan lintas rebuild, tetapi `data` dan `keys` tidak lagi bisa dijelajahi
langsung di path proyek — periksa atau backup dengan
`docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data` (dan
hal yang sama untuk `/app/keys`, mengganti dengan `-f docker-compose.ghcr.yml` untuk GHCR).
`/app/skills` diisi dari skill bawaan image saat volume pertama kali dibuat; dengan checkout lokal
kamu bisa menyegarkannya dengan
`docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./skills/. artex:/app/skills`,
sementara instalasi GHCR tanpa checkout bisa menghentikan stack (`down`) dan menghapus volume
`skills` agar start berikutnya mengisi ulang skill bawaan dari image baru, atau me-mount direktori
host berisi skill kustom. **Instalasi Linux native di filesystem Linux tidak memerlukan overlay
ini** — di sana bind mount host menegakkan ownership dan mode POSIX, sehingga
`docker-compose.yml` default sudah lolos self-test dan tetap menyimpan `./data`, `./keys` dan
`./skills` di host. (Catatan: Docker Engine di dalam WSL2 dengan repository di `/mnt/c` mengalami
keterbatasan bind-mount `0777` yang sama seperti Docker Desktop — gunakan overlay ini atau pindahkan
repository ke filesystem ext4 native WSL2.)

Untuk MCP remote kamu bisa memilih `http` (Streamable HTTP) atau `sse` (SSE legacy) di system
settings. Server SSE legacy biasanya membuka event stream dengan `GET /sse` dan menerima JSON-RPC
lewat `/message?sessionId=...`; konfigurasikan URL sebagai `/sse` dan kirim
`Authorization: Bearer <token>`.

### Opsional: analisis statis binary dengan Ghidra

Sidecar opsional menambahkan `analyzeHeadless` Ghidra di balik tool `ghidra_*` bawaan dan skill
`ghidra`: unggah binary dari direktori run, poll analisisnya, lalu dekompilasi fungsi, daftar string
dan peringkat attack surface. Binary dianalisis, tidak pernah dieksekusi.

```bash
docker compose -f docker-compose.yml -f docker-compose.ghidra.yml up -d
```

Overlay opt-in menjalankan image `ghidra-headless-rest` yang dipin digest pada jaringan Compose
`internal: true` yang terisolasi (tanpa port host, tanpa egress keluar, `read_only`, `cap_drop: ALL`,
`no-new-privileges`, `pids_limit`/`mem_limit`/`cpus`) dan menempelkan `artex` ke `default` dan
`ghidra-internal` (`ARTEX_GHIDRA_URL=http://ghidra:9090`). Tanpa overlay tidak ada yang berubah dan
agent tidak diberi tool ini. Lihat [`docs/ghidra.md`](../ghidra.md) untuk
trust boundary, daftar tool, penggunaan resource dan troubleshooting.

### Opsi 3: binary siap pakai (Releases)

Unduh zip untuk platformmu dari [Releases](https://github.com/BaaRai/ARTEX/releases). Isinya
`artex`, `start.sh` (`start.bat` di Windows), `skills/` dan `config.example.json`:

```bash
cp config.example.json config.json   # fill in the database connection
./start.sh                           # → http://localhost:8787
```

Mulai dengan `start.sh` / `start.bat`, bukan `./artex`: itu skrip daemon yang me-restart proses
setelah backoff. Untuk menjalankannya di background: `nohup ./start.sh >artex.log 2>&1 &`.

#### Memverifikasi rilis

Setiap rilis melampirkan `SHA256SUMS` dan SBOM CycloneDX, `artex-<tag>.cdx.json` (modul Go di
binary linux/amd64, `package-lock.json` frontend, `go.mod`/`go.sum`), di samping zip. Zip-nya
juga membawa attestation provenance build GitHub. Rilis yang diterbitkan sebelum ini ditambahkan
tidak memiliki keduanya.

```bash
sha256sum -c SHA256SUMS                           # add --ignore-missing if you downloaded only some zips
gh attestation verify <zip> --repo BaaRai/ARTEX   # built by this repository's release workflow
```

### Opsi 4: build binary tunggal dari sumber

Membutuhkan Node.js >= 20.9 (Node 22 LTS disarankan; frontend memakai Next.js 16) dan Go. `./build.sh`
memeriksa versi Node di awal.

```bash
cd web && npm ci && npm run build:static && cd ..
rm -rf server/webui/dist && mkdir -p server/webui && cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
./start.sh
```

Hanya `-tags embedui` yang menanamkan frontend ke dalam binary.

### Opsi 5: arsip rilis lintas platform

`build.sh` membangun dan menanamkan frontend, membuang info debug, dan menulis zip untuk Linux
amd64/arm64, macOS amd64/arm64 dan Windows amd64 secara default:

```bash
./build.sh --release
# output: dist/artex-<version>-*.zip

ARTEX_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
./build.sh --target linux/amd64 --upx
```

UPX nonaktif secara default: binary self-extracting mungkin tidak kompatibel dengan sebagian
kernel, lingkungan virtualisasi atau kebijakan keamanan. Lewatkan `--upx` hanya setelah memastikan
runtime target mendukungnya.

---

## Konfigurasi

**Database** (`config.json`, `ARTEX_PG_DSN`, atau variabel environment `ARTEX_PG_*` — lihat [PostgreSQL eksternal](#postgresql-eksternal)):

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "yourpass",
    "dbname": "artex", "sslmode": "disable"
  }
}
```

**LLM**: `export ANTHROPIC_API_KEY=sk-...` (atau `OPENAI_API_KEY`), atau konfigurasikan di halaman
"LLM Configuration" UI, yang juga dapat menambahkan server Ollama lokal sebagai provider tanpa key
(format "Ollama", base URL default `http://127.0.0.1:11434/v1`). Opsional:
`ARTEX_LLM_PROVIDER` (`anthropic | openai | openai-responses | ollama | bedrock | bedrock-gateway`), `ARTEX_LLM_MODEL`,
`ARTEX_LLM_BASE_URL`, `ARTEX_LLM_PROXY`. Daftar model dan tes koneksi hanya menjangkau alamat publik; untuk menguji server lokal, tambahkan `host:port` persisnya ke `ARTEX_LLM_PRIVATE_ENDPOINTS` (dipisah koma, misalnya `host.docker.internal:11434`). Untuk model self-hosted, lihat [docs/local-models.md](../local-models.md) untuk empat pengaturan yang menentukan apakah tugas bisa selesai lewat pembuktian.

**Jebakan Base URL**: untuk format Anthropic, masukkan host **tanpa** `/v1` (misalnya
`https://api.anthropic.com`); ARTEX menambahkan `/v1/messages`. Provider format OpenAI menambahkan
`/chat/completions` (atau `/responses` untuk `openai-responses`), jadi base mereka **memang** berakhir
dengan `/v1` (misalnya `https://api.openai.com/v1`).

**Extra argument Responses**: untuk profil **OpenAI (Responses API)**, masukkan objek JSON di
**Extra arguments (JSON)** untuk menambahkan field top-level ke setiap request. ARTEX menolak
field yang sudah dikendalikannya, termasuk `store` dan `prompt_cache_key`. Misalnya, proyek
[Daybreak Blue](https://developers.openai.com/api/docs/guides/daybreak) yang disetujui dan
menggunakan `gpt-5.6-sol` dapat mengisi `{"access_programs":{"cyber":"daybreak_blue"}}`.
Pilih model dan nilai access-program dari panduan yang tertaut; UI tidak menyimpulkan program
dari nama model. Uji koneksi sebelum menggunakan profil.

**Gateway OpenAI-compatible**: provider apa pun yang menyediakan endpoint
`/v1/chat/completions` gaya OpenAI berjalan lewat format **OpenAI** — tidak perlu format khusus.
Buat profil dengan format **OpenAI**, set **Base URL** ke root `/v1` gateway, tempel key, lalu klik
tombol **↻** di samping *Model* untuk memuat katalog provider (`GET /v1/models`) dan pilih model;
model yang ditambahkan provider nanti muncul pada refresh berikutnya. Misalnya, gateway di
`https://api.example.com/v1` menggunakan API key dari konsolnya.

**Amazon Bedrock (AWS IAM)**: pilih **Amazon Bedrock (AWS IAM)** di System → LLM,
masukkan model ID Bedrock, dan set `AWS_REGION` (atau region di shared AWS profile)
di environment server ARTEX. ARTEX menggunakan default credential chain AWS SDK dan
SigV4. Environment/shared config, role ECS/EC2, profile `role_arn` melalui STS, dan IRSA
Kubernetes didukung. Kredensial sementara tetap dapat di-refresh dan secret AWS tidak
disimpan di profil LLM. Untuk setup environment gunakan `ARTEX_LLM_PROVIDER=bedrock`,
`ARTEX_LLM_MODEL`, dan variabel AWS standar.

Untuk meneruskan variabel environment AWS ke container, tambahkan overlay opsional
`docker-compose.bedrock.yml`. Jika memakai image siap pakai, unduh overlay ini dan simpan
bersama file Compose.

```bash
docker compose -f docker-compose.yml -f docker-compose.bedrock.yml up -d
docker compose -f docker-compose.ghcr.yml -f docker-compose.bedrock.yml up -d
```

Untuk build dari kode sumber, setel `COMPOSE_FILE=docker-compose.yml:docker-compose.bedrock.yml`
di `.env` sebelum menjalankan `./update.sh` (sertakan overlay lain yang Anda gunakan).
Untuk image siap pakai, sertakan kedua argumen `-f` dari perintah GHCR di atas saat menarik image dan membuat ulang stack.

ARTEX mengambil kredensial AWS dari environment saat startup jika
`ARTEX_LLM_PROVIDER=bedrock` disetel atau sudah ada profil Bedrock langsung yang tersimpan.
Jika keduanya tidak berlaku saat startup dan Anda menambahkan Bedrock lewat UI dengan
kredensial environment, setel `ARTEX_LLM_PROVIDER=bedrock` lalu mulai ulang ARTEX sebelum menyimpan atau menguji
profil. Jika memakai Compose, jalankan kembali perintah `up -d` yang sesuai di atas untuk
menerapkan perubahan environment. File kredensial bersama, profil AWS, SSO, dan metadata
instans EC2 (IMDS) dapat menyediakan kredensial tanpa perlu memulai ulang ARTEX.
Untuk instalasi dalam container,
pastikan file konfigurasi, kredensial, dan token AWS yang diperlukan tersedia di dalamnya.

**Gateway Bedrock**: pilih **Bedrock gateway** di System → LLM untuk gateway yang
mengekspos path Bedrock `InvokeModel` dan `InvokeModelWithResponseStream` dan menerima
autentikasi bearer token. Masukkan base URL gateway (misalnya,
`https://gateway.example.com/bedrock`), model ID Bedrock lengkap, dan token
di **Bearer token**. Jika diperlukan, masukkan header statis sebagai satu `Name: Value` per baris
di **Custom gateway headers**. ARTEX menambahkan `/model/{model}/invoke` (atau
`/invoke-with-response-stream`), mengirim `anthropic_version: bedrock-2023-05-31`,
dan mendekode aliran event binary Bedrock. InvokeModel dapat mengembalikan pesan
Anthropic atau chat completion OpenAI (`choices[].message.content`,
dengan reasoning di `message.reasoning`); ARTEX menyesuaikan chat completion menjadi
bentuk pesan yang sama, termasuk saat datang sebagai frame `chat.completion.chunk`.
Jika gateway menolak body request Anthropic dengan HTTP 400, ARTEX
mencoba sekali lagi dengan body chat-completion OpenAI dan mempertahankan format itu untuk request
berikutnya. Masukkan model ID secara manual; format gateway ini tidak memiliki operasi daftar model.
Token dan nilai header kustom dienkripsi di database dan write-only di UI. Mengedit
URL gateway mengharuskan memasukkan ulang token, sehingga kredensial tersimpan tidak bisa dikirim
ke host lain dengan mengubah URL. Format ini untuk gateway ber-autentikasi bearer;
gunakan provider Amazon Bedrock terpisah untuk autentikasi AWS SigV4 langsung.

Untuk setup berbasis environment, set `ARTEX_LLM_PROVIDER=bedrock-gateway`,
`ARTEX_LLM_BASE_URL`, `ARTEX_LLM_MODEL`, dan `ARTEX_LLM_API_KEY`. Opsional
`ARTEX_LLM_CUSTOM_HEADERS` memakai format `Name: Value` yang dipisah baris baru yang sama.

**Penyimpanan arsip tugas**: disk lokal secara default. Set `ARTEX_ARCHIVE_STORAGE=s3` untuk
menyimpan paket tugas dingin di bucket S3-compatible dan melepaskan ruang paket lokalnya setelah
verifikasi. Arsip lokal yang ada tetap dapat digunakan. Lihat
[Penyimpanan arsip tugas](../task-archive-storage.md) untuk konfigurasi, izin,
pemeriksaan integritas, kebutuhan disk sementara dan pemulihan.

**Konkurensi**: jumlah agent worker per tugas, di "System Settings" (default 3).

**Batas output tidak tepercaya (aktif secara default)**: hasil tool untuk worker, planner, chat dan agent utama
dibingkai di antara marker bertag nonce agar model memperlakukannya sebagai data, bukan instruksi.
Tidak diset atau kosong berarti batas aktif; set `ARTEX_UNTRUSTED_BOUNDARY=0` (atau `false` / `off` / `no`) untuk
menonaktifkannya. Biaya: sekitar 154 byte per hasil tool ditambah satu catatan sistem.

**Polling dan loop kegagalan**: worker yang mengulang panggilan Bash atau WebFetch read-only yang sama,
dengan sleep di antara panggilan, dan mendapat response yang sama, berhenti untuk input operator. Guard yang sama
mencakup `ExecuteExtraTool` (setiap custom tool yang ditunda dan setiap tool MCP) dan panggilan
`mcp__…` langsung. Signature-nya adalah nama tool plus fingerprint JSON kanonik parameternya, sehingga urutan
key dan whitespace tidak menyembunyikan pengulangan, dan panggilan Bash atau WebFetch yang terbungkus mempertahankan
aturan tool tersebut. Secara default, response yang berubah memulai streak baru, bahkan untuk pembacaan browser.
Klasifikasi otomatis hanya memakai bagian tool dari `mcp__<server>__<tool>` untuk mengenali
wait dan write. `__` tambahan membuat batasnya ambigu dan mereset streak. Write (seperti `click`, `type`, `fill`, `submit`, atau HTTP
`POST` / `PUT` / `PATCH` / `DELETE`) memutus streak. `SearchExtraTools`, `ask_operator`,
`record_fact`, dan tool platform lainnya terus meresetnya. Tiga pengulangan adalah default
(`ARTEX_ANTIPOLL_REPEAT`, integer 2–100; tidak diset atau tidak valid tetap 3).
Set `ARTEX_ANTIPOLL_EXTRA_RESPONSE_HASH=0` (atau `false` / `off` / `no`) untuk menghitung pembacaan extra-tool
hanya dari signature panggilan. Jika tidak, response harus cocok.
`ARTEX_ANTIPOLL_EXTRA_TOOLS` adalah daftar dipisah koma berisi nama tool persis tambahan atau prefix
yang berakhiran `*` (`browser_*`) untuk tool yang berjalan di luar `ExecuteExtraTool` dan `mcp__…`.
Untuk menimpa klasifikasi otomatis, daftarkan nama tool lengkap dipisah koma. Daftar ini
kosong secara default, mengabaikan huruf besar/kecil dan tidak menerima wildcard. Gunakan nama yang sama untuk panggilan langsung
dan untuk tool di dalam `ExecuteExtraTool`. Tidak perlu entri `ARTEX_ANTIPOLL_EXTRA_TOOLS` terpisah.

```dotenv
ARTEX_ANTIPOLL_READ_TOOLS=mcp__foo__get_status
ARTEX_ANTIPOLL_WAIT_TOOLS=mcp__foo__wait
ARTEX_ANTIPOLL_MUTATE_TOOLS=mcp__foo__custom_action
```

Read memakai pemeriksaan response normal. Wait berperilaku seperti `Sleep`: hasilnya, bahkan `OK` atau string
kosong, tidak menggantikan read sebelumnya. Write mereset streak. Jika sebuah nama muncul di beberapa
daftar, write lebih diutamakan daripada wait, dan wait daripada read. Aturan tetap untuk `Bash`,
`WebFetch`, `Sleep` dan nama reserved seperti `record_fact` dan `knowledge_lookup` tetap berlaku.

Loop kegagalan terpisah menghentikan worker setelah panggilan yang sama gagal dengan error yang sama tiga kali
(`ARTEX_FAILLOOP_REPEAT`, default dan rentang sama), dan kegagalan `ExecuteExtraTool` atau MCP dihitung
di bawah nama tool dalamnya. Kedua knob tidak mengubah pencocokan Bash atau WebFetch.

**Profil kebisingan (nonaktif secara default)**: `ARTEX_NOISE_PROFILE` mengatur laju request yang dikirim ARTEX ke target
(WebFetch, custom tool HTTP, probe enrich). Tidak diset atau `off` mempertahankan perilaku saat ini: tanpa batas,
tanpa cache. `quiet` = 2 req/s per host (burst 4, 1 in flight), `balanced` = 5 req/s (burst 10, 2 in
flight), `aggressive` = 20 req/s (burst 40, 4 in flight). Profil menambahkan jitter, backoff pada
429/503 (menghormati `Retry-After`, retry terbatas, hanya GET/HEAD/OPTIONS), mendeduplikasi GET
in-flight yang identik dan menyimpannya sebentar di cache (60/30/10 s; tidak pernah POST/PUT/PATCH/DELETE), dan mencatat
baris kebisingan per host setiap menit. `ARTEX_TARGET_USER_AGENT` menetapkan User-Agent pada request target
yang tidak membawanya. Dengan traffic capture aktif, perintah Bash yang memakai proxy (curl, wget,
python-requests) juga diatur lajunya, per host dengan rate dan jitter yang sama, dan dihitung di baris
per host yang sama. Batas in-flight, retry dan cache hanya berlaku untuk request ARTEX sendiri. Ini
best effort, bukan batas keamanan. Scanner mentah seperti nmap tidak diatur lajunya, begitu pula
perintah yang melewati proxy (`--noproxy`, variabel proxy yang dihapus). Dengan capture nonaktif,
tidak ada yang diluncurkan dari Bash yang diatur lajunya. Blok prompt low-and-slow menyediakan flag rate dalam
setiap kasus.
Kartu **Target noise** di System settings menetapkan profil saat runtime (tanpa restart) dan menampilkan
counter per host; setelah disimpan, pengaturan itu lebih diutamakan daripada `ARTEX_NOISE_PROFILE`.

**Egress pengayaan DNS (batas sendiri)**: engine pengayaan async melakukan query DNS langsung, bukan
lewat proxy perekam, sehingga HTTP proxy yang dikonfigurasi tidak membawa maupun menyembunyikan lookup tersebut.
`ARTEX_DNS_RESOLVERS` memilih resolver: tidak diset memakai `/etc/resolv.conf` deployment,
`off` menonaktifkan pengayaan DNS, dan daftar dipisah koma berisi `IP`, `IP:port` atau `host:port`
membatasinya ke resolver tersebut. Tanpa resolver yang dapat dipakai, pengayaan tetap nonaktif
alih-alih jatuh ke resolver publik.

**User-Agent Scanner (opt-in per tugas)** menambahkan User-Agent ARTEX yang stabil ke request target yang didukung
agar defender dapat mengorelasikannya dengan assessment yang disetujui. Lihat
[panduan konfigurasi dan triase WAF](../scanner-user-agent.md).

**Panduan agent low-and-slow (nonaktif secara default)**: ketika profil kebisingan diset, planner, worker,
agent utama dan agent chat menerima blok prompt milik kode berisi batas per host dari profil dan
flag rate/delay persis untuk scanner yang terpasang. Ia meminta mereka menguji satu host pada satu waktu, back
off pada 429/503 dan tidak pernah menaikkan rate demi mengejar deadline.

**Anggaran run (nonaktif secara default)**: `ARTEX_TASK_BUDGET_TOKENS` / `ARTEX_TASK_BUDGET_TURNS` membatasi
total belanja satu tugas (putaran planner dan worker); `ARTEX_INTENT_BUDGET_TOKENS` /
`ARTEX_INTENT_BUDGET_TURNS` membatasi satu run worker. Tidak diset atau `0` berarti tanpa batas. Worker tidak
dimulai ketika sisa anggaran tugas tidak menutup estimasi biayanya (rata-rata worker yang selesai, jika tidak
50.000 token dan 10 turn). Mendekati reserve wrap-up (yang lebih besar dari 5% dan 20.000
token, dan 2 turn) tugas masuk wrap-up paksa: planner menulis ringkasan dan penilaian tujuan
final, dan worker hanya boleh write-back. Tugas lalu berakhir `done` jika tujuannya tercapai, jika tidak
`timeout`. Putaran planner normal hanya dimulai ketika sisa anggaran menutup estimasi planner
dan worker berikutnya; setelah belanja melebihi anggaran tugas plus reserve, putaran
planner final dilewati dan tugas selesai tanpa penilaian tujuan final (`timeout`).
Batas praktis: di bawah 50.000 token tidak ada worker yang dimulai; 50.000-70.000 biasanya memberi satu
worker lalu wrap-up; pilih jauh di atas 70.000 untuk eksplorasi sungguhan. Baris planner, worker, judge, dan
compactor di `llm_usage` dihitung kembali ke batas saat ledger dibuat, termasuk
setelah restart dan setelah run yang dihidupkan kembali melepas ledger-nya. Tugas yang dipulihkan dan sudah berada di
reserve wrap-up tidak mendapat worker lain: hanya reserve itu yang tersisa, dan run wrap-up.
Revival otomatis dari tool agent (`set_goals`, `add_intent`) menolak tugas yang timeout, sedang settling dan
kehabisan anggaran; resume operator dari konsol atau chat tetap berfungsi selama tidak ada run
anggaran yang habis.
Chat, dekomposisi tujuan, dan pertanyaan sampingan disimpan pada tugas yang sama dan tidak dihitung.
Rata-rata per worker tidak dipulihkan (baris usage tidak memiliki batas run), jadi estimasi dimulai
dari default sampai ada worker yang selesai di proses ini.

**Sidecar world model (nonaktif secara default)**: `ARTEX_JEPA_MODE` (`off | shadow | active`) memungkinkan
panel meminta sidecar `artex-jepa` opsional untuk menilai lalu lintas yang ditangkap proxy perekam tugas,
dari deskripsi struktural tanpa secret. Ia tidak pernah melebarkan scope atau melarang request, dan sidecar yang lambat atau
mati tidak pernah memblokir tugas. Model mulai tanpa training: rekam transisi dengan
`ARTEX_JEPA_RECORD=true` dan latih dulu, atau unduh checkpoint yang sudah terbit. Jalankan dengan
overlay `docker-compose.jepa.yml` (atau `jepa.enabled` di Helm); lihat [docs/jepa.md](../jepa.md).

**Flag umum**: `./start.sh -addr :8787 -proxy :8788` (`-addr` frontend/API, `-proxy` proxy perekam
lalu lintas).

### PostgreSQL eksternal

ARTEX sudah mendukung instance PostgreSQL 16+ eksternal — layanan `postgres` di
`docker-compose.yml` hanyalah default bawaan. Karena database adalah konfigurasi startup dan
satu-satunya sumber kebenaran sistem, tidak ada pengalih database saat runtime di UI: ubah
variabel environment dan restart server untuk mengarah ke instance lain.

Konfigurasikan koneksi dengan connection string lengkap atau bagian-bagian terpisah:

- **`ARTEX_PG_DSN`**: URL koneksi PostgreSQL lengkap (misalnya
  `postgres://artex:pass@db.example.internal:5432/artex?sslmode=require`). Jika diset, ia lebih
  diutamakan daripada variabel `ARTEX_PG_*` dan kamu bertanggung jawab melakukan percent-encode
  karakter khusus URL di username atau password.
- **Bagian `ARTEX_PG_*`** (disarankan ketika password berisi `/`, `?`, `%`, `@`, `:`, atau spasi —
  ARTEX melakukan percent-encode user dan password serta menghapus `ARTEX_PG_PASSWORD` dari environment
  saat startup):
  - `ARTEX_PG_HOST` — host PostgreSQL
  - `ARTEX_PG_PORT` — port PostgreSQL (default `5432`)
  - `ARTEX_PG_USER` — user database
  - `ARTEX_PG_PASSWORD` — password database (mentah, bukan URL-encoded)
  - `ARTEX_PG_DBNAME` — nama database
  - `ARTEX_PG_SSLMODE` — mode TLS (`disable`, `require`, `verify-ca`, `verify-full`)

#### Compose tanpa layanan `postgres` bawaan

Untuk menjalankan ARTEX terhadap server PostgreSQL eksternal dengan Docker Compose, hapus layanan
`postgres`, blok `depends_on`, dan volume `pgdata` dari `docker-compose.yml`, lalu arahkan
`artex` ke databasemu:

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

Memindahkan PostgreSQL ke host eksternal **tidak** memindahkan direktori runtime `data/` dari disk
lokal. `data/` tetap menyimpan blob lalu lintas HTTP/TCP yang melimpah (`data/traffic/_blobs`),
transkrip LLM, file kerja tugas, dan arsip tugas lokal, sehingga beban berat tetap bisa memenuhi
disk host jika `data/` berada di volume kecil. Mount `data/` pada volume yang ukurannya memadai, dan pertimbangkan
set `ARTEX_ARCHIVE_STORAGE=s3` (lihat [Penyimpanan arsip tugas](../task-archive-storage.md)) untuk
memindahkan arsip tugas dingin ke object storage.

### Deployment reverse proxy (HTTPS / hanya mengekspos 443)

Frontend, API dan stream SSE berbagi port 8787 (binary mendengarkan di `127.0.0.1:8787` secara
default; container Docker mempublikasikan di `127.0.0.1`), dan stream aktivitas same-origin secara
default, jadi **tidak perlu `NEXT_PUBLIC_SSE_BASE`**: ekspos 443 dan biarkan 8787 internal.

SSE mempertahankan koneksi berumur panjang dengan push berkelanjutan, jadi proxy **harus menonaktifkan buffering**;
jika tidak, browser terhubung tetapi tidak pernah menerima event.

Redirect HTTP biasa lebih dulu, agar URL `http://` yang di-bookmark tidak pernah mencapai aplikasi tanpa enkripsi:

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

**Rate limit login di balik proxy**: login mengizinkan 10 percobaan per menit per IP klien. Di balik
proxy setiap request datang dari alamat proxy, jadi tanpa setup tambahan semua pengguna berbagi satu
anggaran dan penyerang yang gagal 10 kali login memblokir semua orang, termasuk admin, hingga 15 menit.
Pertahankan baris `X-Forwarded-For` dan set `ARTEX_TRUSTED_PROXIES` (CIDR dipisah koma, kosong secara
default) ke alamat tempat ARTEX melihat proxy terhubung:

- **nginx dan ARTEX sama-sama di host** (binary, `./start.sh`): peer-nya `127.0.0.1`; jalankan ARTEX
  dengan `ARTEX_TRUSTED_PROXIES=127.0.0.1/32`.
- **nginx di host, ARTEX di Docker** (`docker-compose.yml`): koneksi mencapai
  container dari gateway bridge Docker (alamat `172.x`), bukan dari `127.0.0.1`. Temukan dengan
  `docker network inspect artex_default --format '{{(index .IPAM.Config 0).Gateway}}'` (jaringan
  bernama `<project directory>_default`), taruh `ARTEX_TRUSTED_PROXIES=<gateway>/32` di `.env`, lalu
  `docker compose up -d`.

Untuk peer dalam daftar itu, ARTEX membaca `X-Forwarded-For` dari kanan dan mengambil alamat pertama
yang bukan trusted proxy; dari peer lain header diabaikan. Hanya percayai proxy yang kamu jalankan:
peer yang dipercaya dapat mengklaim alamat klien mana pun.

**Header keamanan**: setiap response membawa `X-Content-Type-Options: nosniff`, referrer policy
same-origin dan CSP `frame-ancestors 'self'`; dokumen konsol tambahan mendapat
`Permissions-Policy` dan COOP/CORP. `Strict-Transport-Security` hanya dikirim ketika request
diketahui HTTPS: langsung lewat TLS, atau via `X-Forwarded-Proto: https` dari trusted proxy. Daftar
yang sama di atas mengaktifkannya, jadi dengan nginx di depan, server 443 menjawab dengan HSTS setelah kamu set
`ARTEX_TRUSTED_PROXIES`.

> Hanya ketika SSE membutuhkan origin berbeda dari halaman (mis. subdomain khusus) kamu perlu set
> `NEXT_PUBLIC_SSE_BASE` **saat build** (nilai itu ditanam ke bundle statis selama `next build`;
> menyetelnya saat runtime container tidak berpengaruh).

---

## Operasional

### Memecahkan masalah tool call kosong

Di transkrip sesi tugas, perluas tool call yang bermasalah dan bandingkan **Command** dan
**Output**. Marker `UNTRUSTED_OUTPUT` menandai batas di sekitar output tool. Itu memang diharapkan dan
sebaiknya tetap aktif saat troubleshooting.

- **Command menampilkan `{}`.** Input tool yang terekam adalah objek JSON kosong. Untuk tool yang
  membutuhkan perintah, ini berarti argumen perintahnya hilang. Periksa model dan versi mana yang
  menghasilkan panggilan itu.
- **Command menampilkan `(empty)` atau `(failed to load)`.** Transkrip tidak memiliki detail input untuk ditampilkan
  atau gagal mengambilnya. Jika catatan sesi memuat perintah, sertakan perbedaan itu dalam
  laporan.
- **Output menampilkan `[]`.** Ini adalah body hasil yang terekam. Periksa indikator sukses atau gagal baris itu
  dan inputnya secara terpisah sebelum menyimpulkan apa yang dijalankan.

Untuk masalah yang berulang, sertakan versi atau commit ARTEX, model dan versinya, dan kutipan
yang sudah disanitasi dari input dan hasil yang bermasalah. Hapus kredensial, data target, dan konten
sensitif lain sebelum membagikannya.

### Meninjau advisory kerentanan yang terbit

Lihat [Meninjau advisory kerentanan yang terbit](../operator-advisory-review.md) untuk
alur kerja review CVE dan GHSA.

### Backup

`scripts/backup.sh` men-dump database Postgres (dan opsional direktori data) dengan output
ber-timestamp dan rotasi:

```bash
scripts/backup.sh --with-data          # db dump + host data/ archive, keep 14
scripts/backup.sh --keep 7             # db only, keep 7
```

> **Dengan `docker-compose.desktop.yml` (named volume):** `--with-data` mengarsipkan direktori host `./data`,
> bukan volume `data` yang dikelola Docker. Backup named volume langsung via
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data`
> (gunakan `-f docker-compose.ghcr.yml -f docker-compose.desktop.yml` untuk GHCR), atau arsipkan dengan
> `docker run --rm -v <project>_data:/from:ro -v "$PWD/backups":/to alpine tar -czf /to/artex-data.tar.gz -C /from .`
> (di mana `<project>_data` adalah volume `data` proyek Compose — periksa nama volume dengan
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml config --volumes` dan
> `docker volume ls`; backup volume `keys` proyek dengan cara yang sama).

Dengan layanan `postgres` berjalan dan database target kosong, pulihkan dump:

```bash
gunzip -c backups/artex-db-<timestamp>.sql.gz | docker compose exec -T postgres \
  sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

Secret yang tersimpan (API key LLM, proxy dan header kustom gateway, env MCP, kredensial tugas, konfigurasi channel notifikasi,
token chat bot,
key pencarian Brave/Tavily, web search dan proxy global, spec eksekusi custom tool,
aturan rewrite capture-proxy) dienkripsi
di database dengan key di `keys/secret.key` (dibuat saat start pertama, mode 0600,
di samping `jwt.key`). **Backup database tanpa key itu tidak dapat memulihkan secret tersebut**: backup
`keys/` bersama dump, secara terpisah. Deployment tanpa disk persisten set
`ARTEX_SECRET_KEY` (32 byte, base64 atau hex, mis. `openssl rand -base64 32`). ARTEX menolak start
ketika database menyimpan secret terenkripsi dan tidak ada key yang tersedia.

Contoh cron harian (03:20, crontab operator):

```
20 3 * * * cd /path/to/ARTEX && scripts/backup.sh --with-data >> backups/backup.log 2>&1
```

### Memperbarui dan meningkatkan versi

> Upgrade mengganti program dan tidak pernah menyentuh data: volume Postgres `pgdata`, `./data`
> (indeks lalu lintas, file tugas, transkrip), `./keys` (`jwt.key`, `secret.key`) dan `./skills`
> dipertahankan. **Tidak perlu langkah database manual**: pada setiap start ARTEX menerapkan baseline
> `schema.sql` bawaannya, lalu [migrasi yang tertunda](../ARCHITECTURE.md#database-migrations) sesuai urutan dependensi, masing-masing
> dalam transaksinya sendiri. Restart binary baru adalah upgrade-nya. Backup `./data`, `keys/` dan
> database sebelum upgrade.

> **Pada [overlay Docker Desktop](#docker-desktop-di-windows-dan-macos) (Windows/macOS)**, `data`,
> `keys` dan `skills` adalah named volume, bukan direktori host. `data` dan `keys` terbawa lintas
> upgrade dengan cara yang sama, tetapi volume `skills` hanya diisi dari image saat pertama kali
> dibuat, sehingga skill bawaan yang diperbarui di image lebih baru tidak sampai ke volume yang sudah ada. Setelah
> upgrade, segarkan dari checkout lokal dengan `docker compose -f docker-compose.yml -f
> docker-compose.desktop.yml cp ./skills/. artex:/app/skills`, atau — untuk instalasi GHCR tanpa
> checkout — hentikan stack dulu (`docker compose -f docker-compose.ghcr.yml -f
> docker-compose.desktop.yml down`, atau `-f docker-compose.yml` untuk build lokal) sebelum menghapus
> volume (`docker volume rm <project>_skills`, periksa nama volume proyek via `docker compose ... config --volumes` / `docker volume ls`) agar start berikutnya mengisi ulang skill bawaan dari
> image baru (alternatifnya, bind-mount direktori host berisi skill kustom).

**Banner update (opt-in, nonaktif secara default)**: jalankan ARTEX dengan `ARTEX_UPDATE_CHECK=1` untuk
menanyakan API rilis GitHub publik tentang tag terbaru, paling sering sekali per 24 jam (di-cache di memori;
pemeriksaan yang gagal tidak dicoba lagi dalam jendela itu). Ketika rilisnya lebih baru, UI web menampilkan
strip yang dapat ditutup yang menautkan ke Releases. Request hanya mengirim `User-Agent: artex-update-check`.
Jika tidak diset, ARTEX tidak membuat request update dan tidak menampilkan banner.

#### Meningkatkan versi dari clone sebelum 2026-10-23

Riwayat repository ditulis ulang pada hari itu untuk menghapus alamat email pribadi dari metadata
commit. Clone yang dibuat sebelum itu tidak bisa fast-forward, dan `./update.sh` sekarang berhenti alih-alih
diam-diam membangun ulang kode lama. Pulihkan sekali, lalu upgrade seperti biasa:

```bash
git stash                 # only if you have local changes
git fetch origin
git reset --hard origin/main
git stash pop             # only if you stashed
```

Datamu tidak terpengaruh: `./data`, volume `pgdata` dan `./skills` bukan bagian dari riwayat git.

#### Opsi 1: skrip update sekali klik

```bash
cd ARTEX
./update.sh
```

Skrip opsional melakukan `git pull`, lalu menawarkan **① Docker update** (membangun ulang image panel, runner dan
sandbox, lalu membuat ulang `artex` dan `artex-runner`) atau **② local build update** (membangun ulang
aset statis frontend, lalu mengompilasi ulang `./artex`; restart proses agar berlaku).

#### Opsi 2: Docker (Compose atau image GHCR)

```bash
cd ARTEX
git pull
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d artex artex-runner
docker image prune -f            # optional
```

Build `--profile build-only` menjaga image sandbox per tugas tetap sesuai dengan checkout,
sama seperti yang dilakukan `./update.sh`; tanpanya, pull yang mengubah `Dockerfile.worker` atau
`Dockerfile.egress-proxy` akan meninggalkan stack yang berjalan pada image lama (#900).

Jika menjalankan container `ghcr.io/baarai/artex` siap pakai secara langsung, tarik tag baru (`docker pull
ghcr.io/baarai/artex:latest` atau `:v<version>` yang dipin) dan buat ulang container dengan mount
`/app/data` dan `/app/keys` yang sama. Jika memakai stack Compose siap pakai, update-nya:

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

#### Opsi 3: binary siap pakai

Unduh zip baru, hentikan proses lama, timpa `artex` dan `skills/` (pertahankan `config.json` dan
`data/`), lalu restart:

```bash
cp -r <extracted dir>/skills ./ && cp <extracted dir>/artex ./
./start.sh
```

#### Opsi 4: build dari sumber

```bash
git pull
cd web && npm ci && npm run build:static && cd ..
rm -rf server/webui/dist && mkdir -p server/webui && cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
# restart ./start.sh
```

---

## Pengembangan

```bash
./dev.sh    # backend(:8787) + traffic proxy(:8788) + frontend next dev(:5173) → http://localhost:5173
```

- Backend: `go run ./cmd/artex` (tanpa `-tags embedui`, frontend tidak ditanamkan)
- Frontend: `cd web && npm run dev` (`/api` di-reverse-proxy ke backend, dengan hot reload)
- Test: `go test ./...`
- Reproduksi pemeriksaan CI cepat secara lokal: `./scripts/verify.sh` (tambahkan `--full` untuk `-race` dan build web statis; tambahkan `--security` untuk `govulncheck`)
- Security scan: instal `govulncheck` dan jalankan `./scripts/verify.sh --security` (CI menjalankannya pada setiap push dan pull request)
- Mock preview (tanpa backend): `cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

---

## Arsitektur

ARTEX adalah **sistem uji penetrasi otonom multi-agent yang digerakkan LLM**: backend monolitik
Go (dengan UI Next.js tertanam) + PostgreSQL. Kemampuan agent berasal dari SDK
[`norma`](https://github.com/Autumn-27/norma) (`agentcore` / `tool` / `permission` / `harness` /
`memory` / `transcript`). Intinya adalah **arsitektur dua graf**, plus dua mekanisme otonomi:
**pertukaran informasi antar worker di tingkat proses** dan **todolist bersama multi-putaran milik planner**.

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
| **Frontend** | Ekspor statis Next.js yang ditanamkan via `go:embed`; tugas, aset, graf eksplorasi dan cakupan, lalu lintas, chat human-in-the-loop |
| **server** | Routing `net/http`, auth JWT, SSE; `Manager` memiliki tugas, engine dan store DB |
| **engine** | Satu `plannerLoop` + N goroutine worker per tugas; klaim intent, timeout/pause/drain |
| **agent** | goals / planner / worker / mainagent; `ToolSet` mengekspos dua graf sebagai tool LLM |
| **db** | Persistensi PostgreSQL (pgx); skema tertanam dan migrasi diterapkan saat startup |
| **Supporting** | Proxy MITM perekam, gerbang persetujuan, pengayaan async, MCP/skill/memori/laporan |

Untuk peta tingkat kode (alur eksekusi, trust boundary, keputusan) lihat
[docs/ARCHITECTURE.md](../ARCHITECTURE.md); untuk startup, prioritas konfigurasi,
backup dan rotasi key lihat [docs/OPS.md](../OPS.md).

---

## Keamanan

Silakan laporkan kerentanan secara privat melalui GitHub Security Advisories; lihat
[SECURITY.md](../../SECURITY.md).

Properti keamanan operasional:

- **Secret at rest**: API key LLM/proxy/header gateway, environment MCP, kredensial tugas, konfigurasi notifikasi,
  token chat bot,
  key pencarian, proxy, spec eksekusi custom tool, aturan rewrite capture-proxy dan snapshot
  bukti lalu lintas dienkripsi
  dengan AES-256-GCM menggunakan `keys/secret.key` (atau `ARTEX_SECRET_KEY`). ARTEX menolak start ketika
  data terenkripsi ada dan tidak ada key yang dapat dipakai.
- **Klaim first-run**: `/setup` membutuhkan token sekali pakai yang dicetak saat startup; UI terikat ke
  `127.0.0.1` secara default.
- **Perlindungan login**: 10 percobaan per menit per IP klien, dengan `ARTEX_TRUSTED_PROXIES` untuk
  atribusi klien yang benar di balik reverse proxy.
- **Output tool tidak tepercaya**: dibingkai sebagai data untuk setiap agent secara default (batas prompt-injection).
- **Integritas rilis**: checksum SHA-256, SBOM CycloneDX dan attestation provenance build GitHub untuk
  arsip rilis.

---

## Tentang proyek ini

Repository ini adalah kelanjutan komunitas ARTEX yang aktif dipelihara, awalnya oleh [Autumn-27](https://github.com/Autumn-27). Ia menyimpang dari yang asli dengan fitur dan perbaikannya sendiri, yang dilacak di [CHANGELOG.md](../../CHANGELOG.md), di bawah lisensi AGPL-3.0 yang sama. Repository aslinya tidak lagi publik, sehingga tautannya mengarah ke profil penulis.

---

## Referensi dan karya sebelumnya

- [Cairn](https://github.com/oritera/Cairn)
- UI detail persetujuan terinspirasi oleh [AegisHook](https://github.com/RuoJi6/AegisHook)

---

## Lisensi dan disclaimer

> Terjemahan ini hanya untuk kemudahan. Teks lisensi dan disclaimer resmi adalah versi bahasa Inggris di [README.md](../../README.md) dan [LICENSE](../../LICENSE).

### Lisensi open source

Proyek ini dilisensikan di bawah **GNU Affero General Public License v3.0 (AGPL-3.0)**; lihat
file [LICENSE](../../LICENSE) untuk ketentuan lengkapnya.

Siapa pun boleh menggunakan, memodifikasi dan mendistribusikan proyek ini, tetapi **karya turunan juga
harus open source di bawah AGPL-3.0**; khususnya, **jika kamu memodifikasi proyek ini dan menyediakannya
kepada pengguna melalui jaringan (misalnya sebagai layanan online), kamu harus menyediakan kode sumber
lengkap yang sesuai kepada pengguna tersebut**.

> **Penting**: lisensi open source tidak membatasi bagaimana perangkat lunak ini digunakan. Pembatasan
> penggunaan dan disclaimer di bawah ini adalah ketentuan tambahan dari maintainer.

**ARTEX adalah tool keamanan ofensif. Gunakan hanya terhadap sistem yang kamu miliki, atau yang secara
eksplisit kamu boleh uji (lab milikmu sendiri, aset organisasimu, atau target program bug bounty /
vulnerability disclosure sesuai scope dan rules of engagement yang dipublikasikan). Penggunaan apa pun
tanpa otorisasi melanggar ketentuan ini.**

### Penggunaan yang diizinkan

- Membaca, mempelajari dan meneliti kode sumber proyek ini;
- Menjalankannya terhadap sistem yang kamu miliki atau di lingkungan lab yang terisolasi;
- Menjalankannya terhadap target bug bounty / vulnerability disclosure yang diotorisasi, sesuai scope
  dan rules of engagement yang dipublikasikan;
- Penelitian akademis dan review kode.

### Tindakan yang dilarang

- Memindai, memeriksa, mengeksploitasi atau menyerang situs web, layanan online atau sistem jaringan apa pun
  tanpa otorisasi eksplisit dari pemiliknya;
- Menguji di luar scope yang dipublikasikan suatu program, atau melanggar rules of engagement-nya;
- Intrusi ilegal, pencurian data, pemerasan, denial of service, atau aktivitas merusak atau kriminal
  apa pun;
- Penggunaan apa pun yang melanggar hukum dan peraturan di negaramu atau wilayahmu.

### Tanggung jawab kepatuhan

Pengguna harus mematuhi semua hukum dan peraturan di negaranya atau wilayahnya mengenai keamanan siber,
perlindungan data dan kejahatan komputer. **Segala tanggung jawab hukum dan konsekuensi yang timbul dari
penggunaan tool ini ditanggung oleh pengguna.**

### Disclaimer

Proyek ini disediakan "apa adanya", tanpa jaminan tersurat maupun tersirat. Para penulis dan
kontributor tidak bertanggung jawab atas kerugian langsung atau tidak langsung, kehilangan data, kerusakan sistem atau sengketa
hukum yang disebabkan oleh penggunaan tool ini (baik digunakan dengan benar maupun tidak). **Mengunduh, menginstal atau
menggunakan proyek ini berarti kamu telah membaca, memahami dan menyetujui semua ketentuan di atas.**

## Sandbox Container (`ARTEX_SANDBOX=required` default)

> **Perubahan yang memutus kompatibilitas:** `ARTEX_SANDBOX` default-nya `required`. Perintah agent
> (`Bash`, shell, tool perintah/skrip kustom) dieksekusi di dalam container `artex-worker`
> sekali pakai per tugas via `artex-runner`, bukan di container panel.
> Jika `artex-runner` tidak tersedia, ARTEX menolak memulai tugas dan menjeda
> tugas yang berjalan tanpa fallback lokal. Untuk keluar secara eksplisit demi
> pengembangan lokal, set `ARTEX_SANDBOX=off` (mencatat banner startup yang mencolok dan menulis
> `sandbox=off` ke event log setiap tugas).

Layanan runner, worker dan proxy adalah bagian dari `docker-compose.yml` dan
file compose GHCR. `install.sh` dan `update.sh` membuat `ARTEX_RUNNER_TOKEN` dan
membangun ketiga image:

```bash
./install.sh          # first install
./update.sh           # existing checkout
```

Manual, dari checkout sumber:

```bash
# Set ARTEX_RUNNER_TOKEN in .env once: paste after ARTEX_RUNNER_TOKEN= what the
# next command prints. Compose runs no command it finds in .env.
openssl rand -hex 32
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

Baris `.env` seperti `ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)` akan membuat
karakter-karakter itu sendiri sebagai token, sama di setiap instalasi. Panel dan
`artex-runner` menolak start dengan token yang berisi `$(` atau `${`.

Dari image yang sudah terbit:

```bash
# ARTEX_RUNNER_TOKEN must be set in .env.
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

`docker-compose.sandbox.yml` tetap ada sebagai overlay kompatibilitas untuk perintah
yang sudah ada; itu tidak lagi diperlukan.

Lihat [`docs/SANDBOX.md`](../SANDBOX.md) untuk API runner, jaringan internal
per tugas, proxy allowlist egress HTTP/SOCKS5, dan batas keamanannya.
