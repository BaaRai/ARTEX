# Kebijakan keamanan

## Versi yang didukung

ARTEX adalah alat pengujian penetrasi otonom. Perbaikan keamanan hanya disediakan untuk lini rilis resmi terbaru. Branch `main` bukan rilis stabil dan dapat berubah kapan saja.

Hanya lini rilis terbaru yang menerima perbaikan keamanan. Rilis lama tidak menerima perbaikan. Upgrade ke rilis terbaru.

Catatan:
- Upgrade ke rilis terbaru sebelum melaporkan kerentanan.
- Fork, build kustom dari commit sembarang, dan versi yang dimodifikasi tidak tercakup dukungan resmi.

## Melaporkan kerentanan

**Jangan membuka issue publik untuk kerentanan keamanan.**

Masuk ke GitHub dan gunakan [formulir laporan kerentanan privat](https://github.com/BaaRai/ARTEX/security/advisories/new). Anda juga dapat mengaksesnya dari tab **Security and quality** repositori di bawah **Advisories** → **Report a vulnerability**. Ini satu-satunya saluran pelaporan.

Sertakan:
- Deskripsi kerentanan dan dampak yang diharapkan.
- Versi ARTEX dan/atau hash commit.
- Lingkungan runtime (OS, Docker/local, PostgreSQL, penyedia LLM, dll.).
- Langkah reproduksi minimal (PoC).
- Log, screenshot, atau sampel traffic dengan **data sensitif dihapus**.
- Usulan remediasi, jika tersedia.

**Jangan mengirim** data pihak ketiga asli, kredensial, token, data pelanggan, atau konten sensitif yang belum disensor.

## Ruang lingkup dan pengujian yang diizinkan

ARTEX adalah alat keamanan ofensif. Uji hanya pada:
- Deployment ARTEX milik Anda sendiri di lab atau lingkungan lokal;
- Sistem milik Anda;
- Target yang secara eksplisit diizinkan secara tertulis (bug bounty, kontrak pentest, dll.).

Pengujian, pemindaian, atau eksploitasi sistem pihak ketiga tanpa izin eksplisit sangat dilarang. Laporan yang melanggar prinsip ini dapat ditutup tanpa tindakan.

## Input tepercaya dan penegakan ruang lingkup

ARTEX memercayai file output scanner (`output.json`) yang dibaca `ingest_bbot`. Field `scope_distance` pada event yang relevan dengan ruang lingkup adalah penilaian scanner itu sendiri dan diterima apa adanya: event yang ditandai scanner sebagai in scope (sesuai konfigurasi `-s`/`--no-scope` miliknya) diperlakukan sebagai in scope tanpa diperiksa ulang terhadap rule set ARTEX.

Boundary kepercayaan yang ditegakkan untuk penyisipan aset adalah `insert_assets`, yang menjalankan setiap kandidat melalui `EvaluateAssetGate`: aturan block selalu berlaku, dan allow-list tugas ditegakkan bila dikonfigurasi. Kandidat yang ditolak dikembalikan sebagai error `insertion forbidden` untuk aset tersebut dan tidak pernah disisipkan, sehingga tidak dapat mencapai eksekusi tugas. `in_scope_not_asset` pada hasil `ingest_bbot` adalah hitungan berbeda: event in-scope yang bukan tipe aset (temuan dan sejenisnya).

Celah yang diterima: bila tugas tidak memiliki allow-list, tidak ada aturan allow untuk diterapkan (aturan block tetap berjalan), dan host apa pun yang dibawa event in-scope yang tidak diblokir masuk ke graph sebagai aset. Operator yang hanya mengandalkan aturan ruang lingkup scanner sebaiknya mengonfigurasi allow-list per tugas, atau meninjau `output.json` sebelum memberikannya ke ARTEX. Pemeriksaan silang event yang diingest terhadap rule set ARTEX sendiri akan mengubah arti konfigurasi scanner yang ada bagi operator tersebut, sehingga diperlakukan sebagai pertanyaan desain yang disengaja (lihat #317), bukan kerentanan yang diterima.

## Daftar model keluar (`POST /api/llm/models`)

`POST /api/llm/models` mengambil daftar model dari endpoint penyedia dan proxy HTTP opsional yang diberikan dalam request. Secara default, ARTEX hanya mengizinkan URL `http` dan `https` yang hostnya hanya ter-resolve ke alamat IP publik (memblokir loopback, jaringan privat RFC1918, IPv6 unique-local `fc00::/7`, link-local/metadata cloud seperti `169.254.169.254`, unspecified, dan alamat multicast, carrier-grade NAT `100.64.0.0/10`, rentang benchmarking `198.18.0.0/15`, `192.0.0.0/24` dan blok reserved `240.0.0.0/4`; alamat NAT64 `64:ff9b::/96` atau 6to4 `2002::/16` dinilai berdasarkan alamat IPv4 yang disematkannya), dan menerapkan pemeriksaan yang sama pada redirect dan saat dial. Jawaban non-200 dari endpoint dilaporkan hanya berdasarkan statusnya; body-nya tidak dikembalikan. Default Ollama lokal bawaan (`http://127.0.0.1:11434/v1`) hanya diizinkan bila request membiarkan `base_url` kosong untuk penyedia `ollama`.

Operator yang menjalankan gateway LLM self-hosted atau Ollama di LAN atau Docker bridge dapat mengizinkan endpoint tertentu dengan `ARTEX_LLM_PRIVATE_ENDPOINTS`, daftar `host:port` persis yang dipisahkan koma (misalnya, `127.0.0.1:11434,host.docker.internal:11434,192.168.1.10:11434`). URL yang `host:port`-nya cocok dengan entri dapat ter-resolve ke alamat loopback atau privat, atau ke alamat di `100.64.0.0/10` atau `198.18.0.0/15` (jaringan overlay, resolver fake-IP), sementara pembatasan skema, pemblokiran link-local/metadata cloud, rentang reserved lain di atas, dan validasi redirect tetap berlaku; semua hal lain tetap ditolak. Membiarkan `ARTEX_LLM_PRIVATE_ENDPOINTS` tidak ter-set atau kosong mempertahankan kebijakan public-only yang ketat.

## Isolasi proses agen

### Tujuan jaringan manajemen

Egress tugas dalam `ARTEX_SANDBOX=required` menolak `100.64.0.0/10` dan
`fd7a:115c:a1e0::/48`, termasuk bentuk IPv4-mapped dan bentuk NAT64/6to4 standar.
Bahkan CIDR tugas persis atau `0.0.0.0/0` / `::/0` tidak dapat membuka rentang ini.
Ini berlaku untuk worker proxy dan panel tools yang menggunakan `sandbox.EgressPolicy`;
tidak menambahkan containment jaringan ke eksekusi sandbox-off atau ke layanan
browser/MCP eksternal. Simpan layanan tersebut di belakang kebijakan jaringan mereka sendiri.

Notifikasi HTTP/SMTP dan Telegram chat bridge menolak rentang yang sama
saat koneksi. Untuk integrasi self-hosted, setel
`ARTEX_NOTIFY_PRIVATE_ENDPOINTS` ke entri `host:port` persis yang dipisahkan koma,
misalnya `relay.example:443,[fd7a:115c:a1e0::42]:8443`. Mulai ulang panel dengan
environment yang diperbarui setelah menambah atau menghapus entri. Dengan Compose,
buat ulang container panel: `docker compose restart` mempertahankan environment lamanya.
Hostname pengecualian harus ASCII (gunakan Punycode untuk domain internasional)
dan tidak membedakan huruf besar/kecil; titik di akhir harus cocok karena mengubah
perilaku pencarian DNS. Port wajib diisi, termasuk port default.
Literal IPv6 boleh menyertakan zone antarmuka, misalnya
`[fd7a:115c:a1e0::42%eth0]:443` (gunakan `%` literal, bukan `%25` yang di-URL-encode).
Zone bersifat case-sensitive dan harus cocok persis; entri ber-zone tidak
memberikan akses ke alamat tanpa zone atau antarmuka lain.
Entri yang tidak valid tidak memberikan akses apa pun. Pengaturan ini hanya membuka rentang manajemen,
bukan tujuan loopback/link-local/metadata. `ARTEX_NOTIFY_ALLOW_LOCAL` tidak
membuka rentang manajemen. Resolusi DNS ke resolver yang dikonfigurasi dan
tautan dashboard yang disertakan dalam pesan tetap berfungsi.

Integrasi LLM mempertahankan kebijakan `ARTEX_LLM_PRIVATE_ENDPOINTS` terpisah mereka.
Allowlist kedua layanan tersebut tidak memberikan akses kepada task tools. Target
jaringan manajemen yang sebelumnya masuk ruang lingkup akan ditolak setelah upgrade diterapkan.

Untuk upgrade, hentikan eksekusi tugas yang terdampak dan akhiri container/Pod worker dan
proxy lamanya, pastikan container/Pod tersebut telah berhenti; pertahankan volume
workspace. Upgrade setiap replika panel, runner, image proxy, dan chart Kubernetes
secara bersamaan, pastikan tidak ada proses panel lama yang tersisa.
Restart runner saja tidak cukup: Kubernetes dapat mengadopsi proxy yang masih aktif
dengan image dan environment sebelumnya, dan pembersihan pemulihan Docker dapat gagal.
Sebelum melanjutkan perintah tugas yang terdampak, buat ulang dan verifikasi sandboxnya:
proxy harus menggunakan image yang diperbarui dan `ARTEX_NEVER_CIDRS` harus memuat
rentang manajemen dan bentuk yang disematkan yang tercantum di atas. Pada Kubernetes, juga verifikasi
bahwa NetworkPolicy per tugas mengecualikan rentang tersebut; pemeriksaan admission Helm
memeriksa penulisan objek dan tidak memperbarui Pod yang sudah ada. Readiness saja tidak memverifikasi
penolakan ini: uji terhadap fixture terkontrol. Verifikasi juga bahwa panel tool menolak
tujuan manajemen terkontrol meskipun ruang lingkup tugas mencantumkannya, dan
verifikasi penolakan notifikasi panel tanpa pengecualian endpoint yang cocok.
Biarkan tugas berhenti bila penggantian atau verifikasi gagal.

CGNAT digunakan bersama jaringan lain; rentang ini tidak mengidentifikasi setiap rute tailnet.
Subnet router dapat mengekspos prefix lain. CIDR terlindungi kustom dan
pengecualian khusus tugas berada di luar kebijakan awal ini; perilaku ruang lingkup dan notifikasi RFC1918
yang tidak terkait tidak berubah.

### Isolasi executor

Server berjalan sebagai root, tetapi proses yang dimulai agen (Bash, interactive shell, custom tools dan stdio MCP servers) berjalan sebagai uid dan gid tanpa hak istimewa yang ditetapkan oleh `-exec-uid` dan `-exec-gid` (default 10001). Hanya direktori run dan home miliknya sendiri (`<data>/exec-home`) yang dapat ditulis oleh proses tersebut. Tidak ada direktori kerja agen yang menjadi ancestor agen lain: agen utama dan planner bekerja di `tasks/<id>/main`, worker di `tasks/<id>/i<N>`, chat di `sessions/<id>`. Parentnya (`tasks/`, `sessions/` dan `tasks/<id>`) adalah root:root 0755, sehingga executor tidak dapat membuat, mengganti nama, atau menghapus entri di sana, dan hanya leaf yang dibagikan ke grup executor (setgid, 0775); dengan drop aktif server membuat setiap level tanpa mengikuti symlink. Entri yang sudah ada pada tugas langsung di bawah `tasks/<id>/` sebelum layout ini (uploads, file yang ditulis agen utama di sana) tidak dipindahkan dan dibagikan lagi ke grup executor, saat start-up dan saat pemulihan arsip, termasuk untuk tugas yang sedang berjalan, sementara `tasks/<id>` itu sendiri tetap root:root 0755: direktori run baru agen utama `main/` kosong pada turn pertamanya, dan artefak sebelumnya tetap di bawah `tasks/<id>/` dan hanya dapat diakses melalui Bash. `keys/` (`jwt.key`, `secret.key`), file konfigurasi dan kunci MITM CA hanya untuk root, dan blok environment server tidak lagi memuat `ARTEX_PG_DSN`, `ARTEX_SECRET_KEY`, kunci API LLM, atau URL proxy dan base URL LLM (Linux). File tools agen (Read, Write, Edit, MultiEdit, LS, Glob, Grep) berjalan di dalam server tetapi hanya menjangkau direktori kerja run: path dibuka melalui `os.Root`, sehingga path absolut di tempat lain, `..` dan symlink yang mengarah keluar ditolak, dan direktori kerja yang dicapai melalui symlink apa pun ditolak. Executor tidak dapat mengganti direktori run atau salah satu parentnya, sehingga race yang tersisa adalah pertukaran antara pemeriksaan `EvalSymlinks` dan pembukaan file di dalam direktori run, yang hanya dapat dilakukan executor di dalam leaf (setiap proses executor memiliki identitas yang sama, sehingga ini berlaku untuk leaf mana pun, tidak pernah untuk leaf itu sendiri atau parentnya). `ingest_bbot` membaca filenya melalui confinement yang sama. Skrip custom tool hanya terlindungi bila penurunan hak istimewa executor aktif: skrip tersebut kemudian ditulis ke `<data>/exec-scripts`, direktori milik root yang dapat dibaca executor dan tidak dapat diubahnya; dengan drop nonaktif skrip tetap ditempatkan di `.tools/` di bawah direktori run. Spill output perintah (seluruh output panggilan tool yang melewati batas ukuran, ditulis Norma di dalam server) mengikuti aturan yang sama: dengan drop aktif, spill ditempatkan di direktori milik root per tugas atau sesi chat di luar direktori run, `<data>/spill/tasks/<id>` atau `<data>/spill/sessions/<id>` (root dengan grup executor, 0750, di bawah parent root:root 0755), yang dihapus dan diarsipkan bersama tugas, atau dihapus bersama percakapan. Executor tidak dapat membuat, mengganti nama, atau menghapus entri di sana. Norma menulis file spill dengan mode 0600 dan server mengubahnya menjadi milik root dengan grup executor, 0640, ketika tool call selesai: agen membacanya dengan Bash, bukan dengan file tools, yang tidak menjangkau luar direktori run. Dengan drop nonaktif, spill tetap ditempatkan di `cmd-output/` di bawah direktori run. Sisa risiko, tidak ditutup di sini: pembacaan dan penulisan root lain berdasarkan path tetap terbuka, dan symlink yang ditempatkan executor dapat mengalihkannya, sehingga root dapat membaca atau menulis di luar workspace. Yang termasuk adalah `ingest_scan_output` (pembacaan root berdasarkan path), upload chat di bawah direktori `tasks/<id>/main/uploads/` atau `sessions/<id>/uploads/`, pengemasan arsip tugas (`lstat` lalu open berdasarkan path), dan output background task yang ditulis Norma di dalam server di bawah `os.TempDir()/norma` (`<tmp>/norma/<session>/tasks/`), path yang tidak dipilih ARTEX: dengan drop aktif server membuat direktori tersebut root:root 0755 saat start-up, sebelum proses agen mana pun berjalan, dan menolak untuk mulai bila direktori tersebut berupa symlink atau bukan direktori, atau bila `<tmp>/norma` yang sudah ada sebelumnya adalah direktori yang dapat ditulis executor (hal ini dapat menolak start yang sebelumnya berhasil; remedinya bagi operator adalah menghapus direktori tersebut atau menyetel `TMPDIR` ke direktori yang tidak dapat ditulis executor; ARTEX tidak pernah memodifikasi atau menghapus direktori tersebut), tetapi direktori yang sudah ada di sana dengan pemilik lain digunakan apa adanya, dengan peringatan di log. `TMPDIR` harus berupa path yang dikontrol root: pemeriksaan start-up mengikuti `TMPDIR` dan hanya memeriksa `<tmp>/norma` dan parent langsungnya, sehingga symlink atau ancestor di bawah direktori yang dapat ditulis executor tidak terdeteksi, dan POSIX ACL tidak diperiksa. Staging image `ask_operator` lebih sempit daripada contoh tersebut. Proses ini membuat `tasks/<id>/uploads` dengan `Mkdir` dan memeriksanya dengan `Lstat` (symlink atau apa pun yang bukan direktori ditolak), memberi salinan nama acak `ask-operator-<unixnano>-<8 hex>.<ext>` yang dibuat dengan `O_EXCL` dan mode 0640, sehingga tidak pernah menimpa file, dan hanya membuka sumber bila `Lstat` pada path dan `Stat` pada file yang dibuka sesuai (`os.SameFile`). Yang masih tersisa di sana: komponen direktori di dalam direktori run dapat ditukar dengan symlink antara pemeriksaan dan pembukaan, sehingga root masih dapat membaca file di luar direktori run dan membuat staging salinannya; direktori `uploads/` yang sudah ada sebelum start-up atau pemulihan arsip dibagikan ke grup executor dan tetap group-writable, sehingga salinan yang distage dapat diganti setelah ditulis dan operator dapat melihat image lain; dengan `fs.protected_hardlinks=0`, hard link ke file yang tidak dapat dibaca executor disalin; dan FIFO yang ditukar masuk setelah `Lstat` memblokir panggilan. Image Docker tidak memiliki program setuid dan `docker-compose.yml` menyetel `no-new-privileges`. Ini adalah lapisan containment, bukan sandbox: executor masih dapat membaca file world-readable di bawah direktori data, mencapai API loopback dan database bila jaringan mengizinkannya, dan menggunakan kredensial apa pun yang diberikan kepadanya melalui platform. Persistence tools (custom tools, MCP servers, skills) secara default memerlukan persetujuan operator.

## Yang diharapkan

Proyek open-source ini dikelola dengan upaya terbaik (best-effort). Kami berupaya mengakui laporan dalam waktu sekitar satu minggu dan memberi kabar terbaru, tetapi kami tidak dapat menjamin jangka waktu respons atau perbaikan tertentu.

## Jika laporan diterima

- Kami akan membuka **GitHub Security Advisory** privat untuk koordinasi.
- Kami akan mengidentifikasi rilis yang memuat perbaikan ketika perbaikan tersebut diterbitkan.
- Kami dapat mengajukan **CVE** bila kerentanan memenuhi syarat.
- Kami akan mencantumkan kredit untuk Anda atau organisasi Anda dalam advisory bila Anda menginginkannya.
- Waktu pengungkapan default: **90 hari** setelah perbaikan tersedia, atau lebih awal berdasarkan kesepakatan bersama. Bila kerentanan sedang dieksploitasi di luar sana, kami dapat mengungkapkannya lebih awal.

## Jika laporan ditolak

Kami akan menjelaskan alasannya, misalnya:
- Bukan kerentanan keamanan, melainkan perilaku yang disengaja.
- Di luar cakupan ARTEX (misalnya, masalah pada penyedia LLM, PostgreSQL, Docker, atau browser).
- Informasi tidak mencukupi untuk mereproduksinya.
- Laporan hanya menyatakan bahwa “alat ini dapat disalahgunakan” tanpa mengidentifikasi kelemahan teknis spesifik di ARTEX.

Bila diperlukan, kami dapat mengubah laporan menjadi issue hardening publik atau permintaan fitur.

## Di luar cakupan

Berikut ini umumnya **tidak** dianggap kerentanan keamanan ARTEX:
- Serangan atau pemindaian terhadap sistem yang bukan milik Anda atau yang tidak Anda izinkan untuk diuji.
- Self-XSS, spam, atau brute-force tanpa dampak nyata.
- Serangan DoS/DDoS skala besar atau kelelahan sumber daya.
- Rekayasa sosial terhadap maintainer atau pengguna.
- Masalah yang hanya ada pada dependensi pihak ketiga dan tidak memengaruhi ARTEX.
- Laporan bahwa “ARTEX dapat digunakan untuk menyerang sistem” ketika pengguna memiliki otorisasi yang sah. Ini sifat alat pengujian penetrasi, bukan kerentanan.
- Header yang hilang atau konfigurasi hardening tanpa dampak keamanan konkret.

## Safe harbor

Kami menyambut riset keamanan yang etis. Bila Anda mengikuti kebijakan ini dan hanya menguji dalam ruang lingkup yang diizinkan, kami tidak akan menuntut Anda secara hukum atas riset beritikad baik. Hal ini tidak membebaskan Anda dari hukum yang berlaku di yurisdiksi Anda.

## Kebijakan pengungkapan

- Jangan mengungkapkan detail kerentanan secara publik sebelum perbaikan tersedia atau sebelum periode pengungkapan terkoordinasi berakhir.
- Jangan menerbitkan PoC publik tanpa persetujuan maintainer.
- Bila Anda tidak menerima respons dalam waktu wajar, hubungi saluran kontak di atas sebelum melakukan pengungkapan.

Terima kasih telah membantu membuat ARTEX lebih aman.

## Rotasi kunci dan startup fail-closed

- **Startup fail-closed**: ARTEX memperketat direktori kunci ke `0700` saat startup
  (mengatasi bind mount host yang menutupi `0700` pada image), memverifikasi dalam
  `IsolationSelfTest` bahwa `keys/`, `jwt.key`, `secret.key`, dan `config.json`
  tidak dapat dibaca oleh UID executor, dan menolak untuk mulai bila pemeriksaan isolasi
  gagal kecuali `ARTEX_ALLOW_UNISOLATED=1` secara eksplisit ditetapkan.
- **Rotasi secret**: Gunakan `scripts/rotate-secrets.sh` (lihat `docs/OPS.md`) untuk
  merotasi `jwt.key` dan `secret.key` secara atomik, mengenkripsi ulang semua secret
  database at rest dalam satu transaksi, dan membatalkan semua sesi JWT aktif.
