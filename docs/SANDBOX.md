# Sandbox ARTEX MVP (`docker-compose.sandbox.yml`)

Overlay sandbox memisahkan **panel** yang privileged (`artex`, yang menyimpan kredensial PostgreSQL, `jwt.key`, `secret.key`, `config.json`, dan kunci LLM) dari container **worker** sekali pakai per task (`artex-worker:local`).

## Komponen

1. **`artex` (panel)**: API, UI, tool khusus DB (`report_finding`, `insert_assets`, `record_fact`). Tidak pernah melakukan mount `/var/run/docker.sock` dan tidak pernah mengeksekusi perintah agent secara lokal ketika `ARTEX_SANDBOX=required` (default).
2. **`artex-runner` (`:8789` pada `runner-net` internal)**: Satu-satunya service yang melakukan mount socket engine. Sisi host berasal dari `ARTEX_DOCKER_SOCK` (default `/var/run/docker.sock`, disetel otomatis untuk Podman rootless), dan selalu di-mount pada `/var/run/docker.sock` di dalam runner, sehingga path itulah satu-satunya yang pernah dihubungi runner. Memerlukan `Authorization: Bearer $ARTEX_RUNNER_TOKEN` pada setiap endpoint, termasuk `GET /v1/health`. Membuat dan melacak satu worker + satu egress proxy per task berdasarkan label Docker (`artex.task=<id>`).
3. **`artex-worker-<id>` (`artex-worker:local`)**: Berjalan sebagai `10001:10001`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `--pids-limit 512`, `--memory 2g` secara default ([dapat dikonfigurasi](#worker-memory-limits)), `--cpus 2`, `tmpfs` terbatas pada `/tmp` dan `/home/exec`, di-mount **hanya** dengan `/app/data/tasks/<id>:/workspace:rw` (ditambah bind read-only opsional yang diizinkan operator secara ketat di bawah `/mnt/extra/<subpath>`, prefix milik root pada rootfs read-only di luar `/workspace`, ketika `ARTEX_WORKER_EXTRA_BINDS` dan `ARTEX_WORKER_EXTRA_BIND_ROOTS` dikonfigurasi), dan terpasang **hanya** pada network `internal: true` per task, yaitu `artex-task-<id>`. Bridge task memerlukan Docker Engine 28 atau yang lebih baru. Runner meminta mode gateway IPv4 dan IPv6 yang terisolasi serta menghambat alamat bridge IPv4. Penolakan daemon atau bridge task lama yang kehilangan isolasi akan menghentikan penyiapan. Sebelum upgrade, hentikan task yang ada dan lepas containernya, lalu hapus bridge lama per task agar runner dapat membuatnya kembali. Workspace terpisah dari network ini. [Catatan rilis Docker Engine 28](https://docs.docker.com/engine/release-notes/28/)
4. **`artex-egress-<id>` (`artex-egress-proxy:local`)**: Terpasang pada `artex-task-<id>` dan `egress-net`. Menegakkan allowlist suffix domain dan CIDR task (deny secara default, memblokir RFC1918, loopback, link-local, endpoint metadata `169.254.169.254`, `fd00:ec2::254`, `168.63.129.16`, `100.100.100.200`, dan IPv6 non-publik atau special-use di luar global unicast `2000::/3` kecuali dinyatakan secara eksplisit dalam `ARTEX_SCOPE_CIDRS`) pada HTTP/HTTPS CONNECT (`:3128`) dan SOCKS5 (`:1080`) dengan DNS pinning (tanpa jendela rebinding). Tidak ada scope yang membuka loopback, alamat unspecified, link-local (`169.254.0.0/16`, `fe80::/10`), `168.63.129.16`, `100.100.100.200`, `fd00:ec2::254`, `fd20:ce::254`, subnet dari `egress-net` (proxy setiap task berada di sana), dari `capture-net` (panel berada di sana) dan dari network task, gateway dari setiap bridge network (alamat Docker host), atau bentuk NAT64 dari rentang IPv4 yang ditolak: runner membaca network saat membuat proxy dan meneruskan daftarnya sebagai `ARTEX_NEVER_CIDRS`. Alamat host lainnya (LAN, publik) tetap dapat dijangkau ketika scope mencakupnya. Rentang overlay manajemen `100.64.0.0/10` dan `fd7a:115c:a1e0::/48` (termasuk bentuk mapped/NAT64/6to4) juga ditolak terlepas dari scope, termasuk oleh tool panel yang menggunakan `EgressPolicy`. Pengecualian endpoint LLM/notifikasi tidak membuka egress task. Saat upgrade, ganti dan verifikasi proxy task yang ada sebelum melanjutkan task; restart runner saja tidak cukup. Lihat [destinasi network manajemen](../SECURITY.md#management-network-destinations). `ARTEX_TASK_DNS` dapat menetapkan resolver proxy; worker tidak pernah me-resolve nama. Daftar `deny_rules` (`exact_domain`, `domain_suffix`, `fuzzy_domain`, `exact_ip`, `cidr`) diterapkan **sebelum** allowlist dan pada alamat yang telah di-resolve, sehingga aturan menolak bahkan ketika host berada dalam scope. Request exec dan MCP stdio sama-sama membawa daftar itu ke runner, yang meneruskannya ke proxy; panel memuat blok aset global yang aktif dan aturan `action=block` tingkat task ke setiap run sandbox; aturan yang tidak valid atau pembacaan aturan yang gagal bersifat fail closed. Aturan URL-only dan fuzzy-IP tetap ditegakkan oleh target gate karena tidak memiliki padanan raw-socket yang aman. Mencatat satu baris JSON per koneksi ke `/app/data/egress-audit/<id>/egress.jsonl` dan stdout.

## Menjalankan dengan sandbox

Runner, worker, dan proxy adalah bagian dari `docker-compose.yml` dan `docker-compose.ghcr.yml`. `install.sh` dan `update.sh` menghasilkan `ARTEX_RUNNER_TOKEN` dan membangun ketiga image:

```bash
./install.sh   # first install
./update.sh    # existing checkout
```

Manual, dari checkout sumber (letakkan `ARTEX_RUNNER_TOKEN` di `.env` sekali saja):

```bash
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

Dari image yang diterbitkan:

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

`docker-compose.sandbox.yml` dipertahankan sebagai overlay kompatibilitas; file ini tidak lagi diperlukan.

## Perubahan breaking: `ARTEX_SANDBOX=required` secara default

Mulai rilis ini, `ARTEX_SANDBOX` secara default adalah **`required`**. Jika `artex-runner` tidak tersedia, ARTEX menolak memulai task baru dan menjeda task yang sedang berjalan, bukan fallback ke eksekusi lokal pada panel.

Untuk keluar dari perilaku ini secara eksplisit dalam pengembangan (mode terdegradasi, yang mencatat banner peringatan startup yang mencolok dan merekam `sandbox=off` di setiap log event task):

```bash
ARTEX_SANDBOX=off
```

### Ketersediaan tool dalam mode required

Perintah task menggunakan tool yang terpasang di image worker. Worker stok mencakup Bash, curl, utilitas DNS, Git, jq, Nmap, dan Python. Panel dan worker memiliki daftar paket terpisah dalam [Dockerfile panel](../Dockerfile) dan [Dockerfile worker](../Dockerfile.worker). Kebijakan egress task juga berlaku untuk setiap unduhan dependensi runtime yang dimulai di dalam worker.

### Emulator Android (KVM opsional)

Worker tidak memiliki `/dev/kvm`, sehingga emulator Android di dalamnya berjalan dalam TCG (software): berfungsi, tetapi lambat. Dengan `ARTEX_WORKER_KVM=on`, runner meneruskan `/dev/kvm` ke worker dan menambahkan `ARTEX_WORKER_KVM_GID` sebagai grup supplementary (device tersebut adalah `root:kvm 0660` pada host dan worker berjalan sebagai uid 10001). Host harus mengekspos device tersebut dan image worker harus membawa emulatornya. Nonaktif secara default: `/dev/kvm` memungkinkan agent membuat virtual machine, yang memperlebar sandbox.

### Endpoint ADB Android (worker dan REA MCP)

Task mencapai perangkat Android eksternal hanya melalui endpoint server ADB yang dikonfigurasi runner; worker tidak memiliki rute langsung dan tidak ada subnet host yang masuk ke `task_scope`. Tetapkan dua variabel runner berikut:

- `ARTEX_ADB_ENDPOINTS`: entri `ip:port` yang persis (prefix `tcp:` opsional) untuk endpoint **server** ADB, misalnya `172.22.0.1:5037`. Runner memberikan setiap egress proxy task izin SOCKS5-only yang persis untuk entri ini (tidak pernah CIDR, tidak pernah HTTP/HTTPS) dan meneruskan yang pertama ke worker dan container REA MCP sebagai `ARTEX_ADB_ENDPOINT`.
- `ARTEX_ADB_SERIAL`: satu serial perangkat yang diekspos ke task (format `adb devices`, misalnya `emulator-5554`). Variabel ini diperlukan untuk jalur ADB dan ditegakkan oleh filter protokol ADB pada egress proxy serta oleh task broker; tidak ada serial perangkat lain pada server ADB tersebut yang terlihat atau dapat dijangkau.

Ketika proses panel memiliki `ARTEX_ADB_ENDPOINTS` dan `ARTEX_ADB_SERIAL` (file compose meneruskan keduanya ke panel dan runner), sel cakupan yang memerlukan perangkat dihitung menuju penyelesaian mode cakupan, alih-alih dilewati sebagai static-only. Jaga variabel ini tetap konsisten di lingkungan panel, runner, dan task. Ini adalah pemeriksaan konfigurasi, bukan probe keterjangkauan langsung: jika perangkat yang dikonfigurasi tidak dapat dijangkau, tutup sel perangkat dengan outcome yang tercatat atau minta operator untuk mengabaikannya.

Image worker dan REA MCP memasang shim `adb` platform-tools yang dipin (`/usr/local/bin/adb`, Linux/amd64) dan `artex-adb-broker`. Saat pertama kali digunakan, shim memulai broker pada loopback worker; client adb asli berbicara dengan `ADB_SERVER_SOCKET=tcp:127.0.0.1:5037`. Broker meneruskan setiap koneksi melalui proxy SOCKS5 task ke endpoint yang persis, menetapkan serial, menolak perintah seluruh server (`host:kill`, transport perangkat lain, `host:forward`), menolak `reboot` dan `tcpip`, serta mengimplementasikan `adb forward tcp:<port> ...` sebagai listener loopback di dalam container task. Dengan demikian Frida mencapai perangkat melalui `adb forward` (atau tool perangkat remote REA) tanpa mengekspos port host kedua. Egress proxy secara independen mem-parsing stream kontrol ADB pada endpoint yang diizinkan, sehingga proses worker yang membuka koneksi SOCKS5-nya sendiri tetap tidak dapat mematikan server, menujukan perangkat lain, atau mengirim service yang tidak aman. Izin exact-IP yang ada, preseden aturan blok, dan keputusan audit `allow_adb`/`deny_adb` tidak berubah.

`nmap` pada PATH worker adalah pemindaian TCP connect melalui proxy task ([cmd/artex-nmap](../cmd/artex-nmap), terpasang sebagai `/usr/local/bin/nmap`). Worker tidak memiliki default route dan nmap stok mengabaikan `ALL_PROXY`, sehingga `/usr/bin/nmap` melaporkan setiap port dari target yang disetujui sebagai `filtered
(net-unreach)`. Shim melakukan satu SOCKS5 CONNECT melalui proxy task per target dan port, sehingga scope proxy, daftar never, dan log audit yang memutuskan setiap koneksi. Port dinyatakan `open` hanya ketika proxy yang membuat koneksi. Setiap port lain adalah `inconclusive`, karena proxy menolak alamat di luar scope atau yang masuk denylist, port tertutup, port terfilter, dan host yang tidak dapat dijangkau secara sama; pemindaian tanpa proxy yang dapat digunakan menyatakannya dan keluar dengan kode 1. Shim menerima `-sT -Pn -n
-6 -p -oN -oX --open --reason -v -d -T --max-rate --max-retries
--unprivileged` dan target berupa satu alamat IP atau nama host, menolak SYN mentah, UDP, ICMP, dan mode raw-packet lainnya, serta dibatasi menjadi 1024 koneksi per run, 16 yang berjalan bersamaan (1 pada `-T0` sampai `-T2`), 10 detik per koneksi, dan 5 menit per run. Deteksi versi (`-sV`), script default (`-sC`), dan opsi script lainnya (`--script`) tidak didukung dan ditolak dengan daftar opsi yang didukung; deteksi OS (`-O`) dan `-A` ditolak sebagai mode raw-packet. Hasil dari `/usr/bin/nmap` stok di worker, `filtered` atau `net-unreach`, bersifat inconclusive, bukan bukti bahwa port tertutup atau terfilter. Tanpa `-p`, shim memindai 1000 port paling sering pada file services milik nmap. Proxy me-resolve target nama host, sehingga output `-oX` dari pemindaian seperti itu tidak memiliki alamat dan `ingest_scan_output` melewatinya: pindai alamatnya untuk meng-ingest hasil.

Dalam mode required, retest temuan mendapatkan worker, egress proxy, dan workspace sendiri pada `tasks/retest-<conversation-id>`. Bash dan tool file yang terbatas berbagi workspace tersebut. Giliran retest pertama mewarisi scope egress yang saat ini telah disetujui operator dari task sumber melalui scope builder yang sama seperti task normal. Bukti temuan, catatan retest, dan pin persetujuan percakapan tidak memberikan egress. Temuan tanpa task sumber atau scope yang disetujui dapat menjalankan perintah lokal di worker, tetapi akses jaringannya tetap ditolak secara default. Target approval gate percakapan tetap berlaku.

Worker, proxy, dan network dihapus ketika retest selesai, gagal, atau dibatalkan; file workspace dan transkrip percakapan dipertahankan. Retest baru menggunakan workspace baru. Diskusi lanjutan dari retest yang telah selesai dan chat mandiri biasa tidak memperoleh konteks eksekusi sandbox, sehingga mereka tidak ditawari Bash, WebFetch, atau tool perintah kustom, script, dan HTTP kustom (lihat #805). Periksa transkrip sebelum menafsirkan **Cannot confirm**: target yang ditolak, dependensi worker yang hilang, atau runner yang tidak tersedia tetap mencegah verifikasi.

## Migrasi izin saat startup

Dengan server root dan penurunan privilege executor yang diaktifkan, startup pertama memperbaiki izin workspace task/session yang ada secara rekursif. Migrasi direktori yang berhasil dicatat dalam `<data>/.exec-permissions-v1` (milik root, 0700, di luar arsip task). Startup berikutnya memeriksa metadata direktori task/session/run tanpa membuka isi workspace yang tidak berubah dan telah dimigrasi.

Catatan yang hilang, UID/GID executor yang berubah, direktori yang diganti, izin root yang berubah, atau penambahan/penghapusan langsung memicu migrasi lain pada direktori tersebut. Restore arsip selalu memperbaiki tree yang diekstrak. Catatan diterbitkan hanya setelah migrasi snapshot direktori yang stabil berhasil; pass yang terinterupsi atau penambahan/penghapusan selama penelusuran akan diulang kembali. Penggantian direktori selama migrasi akan menggagalkan startup, alih-alih mensertifikasi tree yang berbeda. Tanpa cache (termasuk restore arsip), penulisan bersamaan tidak menambah kondisi kegagalan baru; error I/O biasa dan hard-link tetap menggagalkan perbaikan.

Ini adalah **migrasi startup pertama**, bukan perbaikan izin berulang. Berbeda dengan rilis sebelumnya, restart tidak memperbaiki file atau direktori yang baru dibuat di bawah root yang telah dimigrasi: entri bersarang 0600/0700 tetap seperti itu, dan mungkin tidak dapat diakses oleh executor. Setelah restore eksternal atau perubahan manual **di dalam** workspace yang ada, hapus `<data>/.exec-permissions-v1` saat ARTEX berhenti untuk memaksa perbaikan lengkap pada startup berikutnya. Pertahankan izin file saat menyalin data. Direktori data yang dapat ditulis oleh pengguna lain tidak dapat menyimpan catatan ini dengan aman, sehingga direktori tersebut mempertahankan penelusuran startup penuh.

Self-test isolasi, perlindungan kunci, dan pemeriksaan symlink/hard-link pada perbaikan rekursif tetap diaktifkan. Pemindaian izin blob trafik tidak berubah. Log startup melaporkan jumlah direktori yang digunakan kembali/dimigrasi dan waktu penyiapan izin yang telah berlalu.

## Catatan penguatan keamanan

### Pembersihan worker setelah error eksekusi

Timeout perintah, pembatalan, atau stream eksekusi yang rusak menghapus container worker yang menjalankan perintah. Runner juga menghapusnya ketika Docker tidak dapat mengonfirmasi bahwa exec telah selesai. Ini menghentikan child yang terlepas dan **semua perintah bersamaan lainnya serta service latar belakang di task tersebut**. Exec berikutnya membuat ulang worker; direktori `/workspace` task tetap ada. Perintah yang berhasil mempertahankan workernya dan dapat meninggalkan service latar belakang yang disengaja tetap berjalan.

Pembersihan menggunakan ID container yang ditangkap, sehingga penyelesaian yang tertunda tidak dapat menghapus worker pengganti atau worker task lain. Penghapusan yang gagal mengembalikan error dan mempertahankan worker dalam keadaan terlacak untuk dicoba lagi. Penghapusan task menghapus workernya sebelum proxy dan network-nya, termasuk ketika tidak ada proses aplikasi yang tersisa di worker.

Jalankan test unit dan test Engine yang disimulasikan dengan `go test -race ./sandbox`. Pada host Docker khusus dengan image sandbox yang telah dibangun, aktifkan test pembersihan detached-child dengan:

```bash
ARTEX_SANDBOX_DOCKER_TEST=1 go test ./sandbox -run TestDockerTimeoutRemovesDetachedChild -v
```

- **Log audit egress yang tahan manipulasi**: `artex-egress-<id>` menulis log koneksi JSONL ke bind mount khusus proxy (`/app/data/egress-audit/<id>/egress.jsonl`, di-mount pada `/audit:rw` di dalam proxy) dan stdout. Container worker hanya melakukan mount `/app/data/tasks/<id>:/workspace:rw` dan tidak dapat membaca, memotong, atau memalsukan log audit egress.
- **Kill-switch yang didukung kernel (tanpa state yang dapat ditulis agent)**: `artex-worker-<id>` menjalankan `/usr/local/bin/artex-exec-wrap --init` sebagai PID 1 (melakukan reaping untuk semua child yatim). Pada `POST /v1/tasks/{id}/kill`, `artex-runner` mengeksekusi `/usr/local/bin/artex-exec-wrap --kill-uid 10001` sebagai uid `10001` (mempertahankan `--cap-drop ALL`) dengan memindai `/proc` secara langsung (mengalahkan `setsid`, `nohup`, daemon double-forked bersarang, `trap '' TERM`, dan manipulasi `/tmp`), memverifikasi tidak ada proses uid-10001 non-PID-1 yang tersisa, dan fallback ke penghapusan paksa container worker jika pemeriksaan apa pun gagal.
- **Penahanan browser & `WebFetch`**: Dalam mode `ARTEX_SANDBOX=required`, server MCP stdio lokal (termasuk MCP browser privat default) dilewati pada panel; `WebFetch` menegakkan `sandbox.EgressPolicy` task pada setiap URL, hop redirect, dan dial yang dipin (dengan retry langsung dinonaktifkan); dan MCP browser bersama yang di-host panel dan bersifat opt-in hanya dilampirkan ketika `target_gate` diaktifkan atau egress proxy eksplisit dikonfigurasi, dengan setiap URL navigasi browser yang melewati gate terhadap `sandbox.EgressPolicy` task (penahanan eksekusi + fetch/browser panel yang ter-gate scope; isolasi network browser subresource penuh memerlukan menjalankan browser bersama di belakang `egress-guard` dalam `EGRESS_MODE=enforce`).

- **Penangkapan trafik dan tool panel**: dengan penangkapan trafik aktif, `WebFetch` dan tool http dengan `use_recording_proxy` melewati recording proxy (`traffic.ProxyAddr()`, `127.0.0.1:8788` secara default). Dialer sandbox membuka tepat `host:port` tersebut sebagai hop proxy, yang didaftarkan panel saat startup (`agent.SetSandboxRecordingProxy`), dan hanya untuk panggilan yang memang menggunakan proxy tersebut; URL target dan setiap hop redirect diperiksa terhadap `sandbox.EgressPolicy` task sebelum proxy diminta untuk URL itu, seperti di belakang proxy mana pun. Recording proxy tidak memiliki pemeriksaan destinasi dan akan me-resolve nama itu kembali, sehingga dialer juga mem-pin setiap koneksi yang dibukanya ke proxy (`traffic.PinUpstream`): proxy mengirim setiap koneksi upstream dari koneksi client tersebut ke leg loopback panel, di mana policy yang sama (policy task saat ini pada setiap koneksi) me-resolve, memeriksa, dan menghubungi target. Alamat yang disetujui dibuka dengan cara recording proxy meninggalkan panel: melalui egress proxy global ketika ada yang disetel, langsung jika tidak. Nama yang melakukan rebinding ke loopback atau alamat metadata antara pemeriksaan URL dan dial akan ditolak di sana. Tanpa pin yang terdaftar tidak ada hop. Loopback tidak ditambahkan ke scope task, dan alamat, port, atau proxy loopback lainnya tetap diperiksa sebagai target.

- **Tidak ada drift scope (`approved_by_operator`)**: Hanya baris `task_scope` yang disetujui operator (`approved_by_operator = true`, disetel secara eksklusif melalui API/UI operator atau `TaskCreateOptions.CompanyIDs`) dan `task_intercept_rules` operator yang memberikan egress sandbox ke Bash, `WebFetch`, dan browser bersama. Baris yang ditambahkan agent (`add_task_scope`), ditambahkan otomatis (`insert_assets`), dan yang diperluas bersifat coverage-only (`approved_by_operator = false`). Task tanpa scope yang disetujui menolak semua egress secara default.

### Batasan memori worker

Setiap worker Docker secara default memiliki **2048 MiB (2 GiB)**. Saat startup, `artex-runner` membaca `ARTEX_WORKER_MEMORY_MIB` sebagai integer dari **512 sampai 32768**. Nilai kosong mempertahankan default. Nilai tidak valid mencatat peringatan dan fallback ke 2048 MiB.

Batasan diterapkan ketika Docker membuat worker. Container yang sudah ada mempertahankan batasan sebelumnya, bahkan setelah restart runner. Worker pengganti untuk task yang sama menggunakan pengaturan saat ini.

Kubernetes menggunakan `ARTEX_KUBE_WORKER_MEMORY_LIMIT` (default `2Gi`). Egress proxy Docker mempertahankan batasan 256 MiB, dan [Container MCP](MCP-CONTAINERS.md) menggunakan nilai `memory_mib` dari profilnya sendiri.

### Penangkapan trafik perintah worker

Dengan penangkapan trafik aktif dan `ARTEX_CAPTURE_UPSTREAM` disetel pada runner (file compose menyetelnya ke `artex:8788` dan memasang panel pada `capture-net` internal, `ARTEX_CAPTURE_NET`), trafik HTTP(S) dari perintah worker yang di-sandbox mendarat di traffic store, seperti perintah Bash lokal:

1. `HTTP_PROXY` / `HTTPS_PROXY` worker tetap `artex-egress-<id>:3128`. Egress proxy memeriksa setiap request HTTP biasa dan setiap `CONNECT` terhadap policy task (scope, never-list), dengan penolakan yang sama dan entri audit yang sama (`http`, `https-connect`) seperti tanpa penangkapan.
2. Request yang diizinkan diteruskan ke recording proxy pada `ARTEX_CAPTURE_UPSTREAM` dengan marker `Proxy-Authorization` berupa `artex-capture:<direct port>:<capture token>[:<task id>]` (ID task mengatribusikan exchange yang direkam; ID itu bukan bagian dari secret yang diautentikasi); recording proxy merekamnya (dan mengatur lajunya berdasarkan noise profile, seperti mengatur perintah Bash lokal). Token adalah secret yang dibuat recording proxy saat startup; panel mengirimkannya dengan setiap request exec dan runner memberikannya hanya kepada egress proxy task. Recording proxy membuka chain untuk marker dengan token tersebut, pada request pertama yang dikirim koneksi client ke proxy itu sendiri, dan mempertahankan rute itu untuk koneksi tersebut: marker tanpa token ditolak dengan `407`, dan marker di dalam tunnel yang diintersep atau pada request berikutnya diabaikan.
3. Recording proxy tidak memiliki pemeriksaan destinasi, sehingga untuk koneksi yang ditandai, proxy tidak pernah menghubungi target: setiap koneksi upstream dari koneksi client tersebut (target `CONNECT`, request HTTP biasa, request dalam tunnel yang diintersep yang menamai host lain, WebSocket) kembali ke direct leg milik egress proxy yang sama pada `:3129`, pada alamat peer dari koneksi yang ditandai. Direct leg adalah policy yang sama tanpa chain: leg ini memeriksa, mem-pin, dan menghubungi target serta mencatat entri `capture-http` / `capture-https-connect` (penolakan termasuk di dalamnya).

Dengan demikian, setiap koneksi ke target tetap dibuka oleh egress proxy task berdasarkan policy-nya; redirect adalah request proxy baru dan diperiksa lagi, dan nama yang melakukan rebinding di antara dua leg ditolak oleh direct leg. Jika recording proxy tidak dapat dijangkau, request yang diizinkan gagal dengan `502`, alih-alih dikirim tanpa direkam.

Panel tidak berada pada `egress-net`: proxy setiap task berada di sana, bersama container apa pun yang dilampirkan operator, dan recording proxy (`:8788`) serta panel (`:8787`) akan dapat dijangkau dari semua container tersebut. Proxy task bergabung dengan `capture-net` hanya saat dalam keadaan chained, dan subnet `capture-net` berada pada never-list setiap proxy, sehingga tidak ada scope yang memungkinkan worker mencapai panel melalui proxy-nya. Deployment yang masih mempertahankan file compose lama tetap memasang panel pada `egress-net`: gunakan file baru saat upgrade.

Runner menulis recording CA (hanya sertifikat; request ditolak jika tidak demikian) ke `<audit root>/_capture-ca/<id>/ca.pem` dan melakukan mount direktori tersebut secara read-only pada `/etc/artex-capture` di worker; saat penangkapan aktif, setiap perintah mendapatkan `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`, dan `NODE_EXTRA_CA_CERTS` yang menunjuk kepadanya, menggantikan path CA milik panel sendiri. Mengaktifkan atau menonaktifkan penangkapan membuat ulang egress proxy task (bukan worker), dan hal yang sama berlaku untuk token penangkapan baru (restart panel): sampai perintah task berikutnya membuatnya kembali, proxy chained yang masih memegang token lama ditolak oleh recording proxy (`407`, sebuah `502` untuk worker). Dengan penangkapan nonaktif, atau `ARTEX_CAPTURE_UPSTREAM` kosong, proxy menghubungi target secara langsung seperti sebelumnya.

Batasan: SOCKS5 (`ALL_PROXY`, wrapper `nmap`) tidak direkam, sehingga pemindaian connect tetap melaporkan port terbuka hanya ketika egress proxy yang membuat koneksi; perintah yang melewati `HTTP(S)_PROXY`, atau yang menggunakan direct leg itu sendiri, ditegakkan tetapi tidak direkam. Trafik chained tidak menggunakan egress proxy global (egress proxy menghubungi target, seperti selalu dilakukannya dalam mode sandbox). Exchange disimpan berdasarkan host seperti setiap penangkapan lainnya. Ini adalah backend Docker; backend Kubernetes mengabaikan state penangkapan.

### Penulis scope operator & semantik restore arsip

| Jalur penulisan | Menetapkan `approved_by_operator` | Catatan |
|---|---|---|
| `POST /api/tasks` (`TaskCreateOptions.CompanyIDs`, operator API) | `true` | Perusahaan yang dipilih operator saat pembuatan task |
| `POST /api/tasks/{id}/scope` (`AddOperatorScope`) | `true` | API/UI operator; mempromosikan baris coverage yang belum disetujui yang sudah ada jika ada |
| `POST /api/tasks/{id}/retarget` (`db.RetargetTask`) | `true` | Retarget oleh operator ke host target yang baru disediakan |
| `add_task_scope` (`AddAgentScope`) | `false` | Coverage-only dari agent (bahkan jika `source="manual"` diteruskan) |
| `insert_assets` (`AddAutoScope`) | `false` | Coverage-only dari penemuan otomatis |
| `spawn_task` (`CompanyScopeByAgent: true`) | `false`; `true` hanya untuk perusahaan yang seluruh inventarisnya disetujui operator **dan** task pemanggil itu sendiri telah disetujui operator | Persetujuan tetap hanya diwariskan melalui batas kepercayaan pemanggil (#841); spawn tanpa pemanggil task (sesi chat, API langsung) tetap coverage-only sambil menunggu konfirmasi operator (#830) |
| Restore arsip (`restoreTaskScopes`) | dipertahankan (`false` jika tidak ada) | Arsip pasca-0023 mempertahankan `approved_by_operator`; arsip lama pra-0023 secara default menjadi `false` (fail-closed, operator harus menyetujui ulang baris scope sebelum egress sandbox diberikan) |

### Persetujuan target-gate vs egress worker (perilaku MVP)

Dalam mode `ARTEX_SANDBOX=required`, **persetujuan target-gate hanya membersihkan gate persetujuan tool-call; egress worker (serta `WebFetch` sandbox dan navigasi browser bersama) tetap memerlukan entri Task Scope yang disetujui operator (`POST /api/tasks/{id}/scope`) atau aturan allow task.**

Perilaku ini ditampilkan secara eksplisit, bukan gagal secara diam-diam:
- Menyetujui request target-gate yang tertunda melalui `POST /api/intercept/pending/{id}/decide` atau `POST /api/intercept/pending/batch-decide` menyertakan `sandbox_egress_note` dalam respons JSON ketika `ARTEX_SANDBOX=required`.
- Setiap penolakan egress sandbox dari proxy per task (`HTTP 403`), `WebFetch`, dan browser bersama menyatakan secara verbatim bahwa persetujuan target-gate hanya membersihkan gate tool dan mengarahkan operator untuk menyetujui target di Task Scope.
- Task dalam mode Turbo tidak mengubah hal ini: Turbo menerima request target-gate secara otomatis, yang membersihkan gate tool-call persis seperti klik, dan egress worker tetap memerlukan entri Task Scope yang disetujui operator atau aturan allow task.

### Membaca tampilan egress yang ditegakkan

`GET /api/tasks/{id}/egress` (auth operator) mengembalikan apa yang dipakai untuk memulai proxy per task dan apa yang telah diputuskan belakangan ini, sehingga operator dapat membedakan host yang diblokir dari host yang tidak disetujui apa pun: mode sandbox, allowlist sebagaimana diserahkan ke `artex-egress-<id>` (`domains` dan `cidrs`, yang diturunkan persis seperti proxy menurunkannya, yaitu scope task yang disetujui operator, grant perusahaan yang dibekukan, dan aturan allow task operator), jumlah aturan allow task yang juga memberikan egress, apakah `/app/data/egress-audit/<id>/egress.jsonl` ada (`audit_written`, dengan `audit_size` dan `audit_mtime`), dan baris keputusan terbaru darinya (`entries`: task, waktu, host, port, alamat ter-resolve, protokol, keputusan, byte), dengan `entries_truncated` ketika baris lama dipotong. Pembacaan terdegradasi tetap `200`: file audit yang belum ada mengembalikan `audit_written=false` tanpa entri, dan pembacaan scope PostgreSQL yang tidak tersedia mengembalikan `scope_error` yang tidak kosong, alih-alih menggagalkan request. Tab Overview task menampilkannya dalam kartunya, `Task egress`.

### Catatan upgrade (migrasi `0023`)

- Migrasi `0023_task_scope_operator_approval.sql` menambahkan `task_scope.approved_by_operator BOOLEAN NOT NULL DEFAULT FALSE` dan mengisi balik `approved_by_operator = TRUE` untuk semua baris `source = 'manual'` yang ada, sehingga task yang discope operator hasil upgrade mempertahankan egress sandbox segera.
- Scope turunan goal/agent (`source = 'agent'`, dibuat melalui `add_task_scope`) dan scope hasil penemuan otomatis (`source = 'auto'`, dibuat melalui `insert_assets`) tetap `approved_by_operator = FALSE` (coverage-only) dan **harus disetujui ulang sekali melalui UI Task Scope (`POST /api/tasks/{id}/scope`)** jika egress sandbox diperlukan untuk host tersebut.
