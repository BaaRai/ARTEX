# Ruang lingkup eksekusi terkelola dan audit akses

Status: **terimplementasi sebagian; Docker adalah backend eksekusi saat ini**.
Direkonsiliasi pada 2026-12-02 terhadap main
[`8f91643`](https://github.com/BaaRai/ARTEX/tree/8f91643).
PR ini hanya memperbarui desain dan penilaian penyelesaian; PR ini tidak mengubah
perilaku runtime, dependensi, atau default apa pun.

Pilihan Go/bubblewrap awal pada 2026-11-27 dan urutan pengiriman tetap empat PR sudah
digantikan. Main sudah mengimplementasikan isolasi tugas dan egress terarah dengan Docker;
tidak ada alasan untuk membangun backend bubblewrap kedua untuk memenuhi persyaratan
yang sama. **Fondasi eksekusi sudah dirilis, tetapi desain audit penuh dan otorisasi aksi
yang independen belum.** Jangan tutup issue fitur tersebut hanya karena perintah
berjalan dalam container.

Pelacakan: [audit #553](https://github.com/BaaRai/ARTEX/issues/553),
[runtime #554](https://github.com/BaaRai/ARTEX/issues/554),
[desain #555](https://github.com/BaaRai/ARTEX/pull/555).
Deskripsi issue mempertahankan usulan sebelumnya; matriks di bawah mengidentifikasi
apa yang digantikan oleh revisi ini dan apa yang tetap menjadi persyaratan penerimaan.

## Penilaian penyelesaian

"Main" berarti kode yang telah digabungkan pada baseline yang disematkan, bukan setiap platform telah terkualifikasi.
"PR tertunda" berarti terimplementasi pada branch review, bukan tersedia di main.

| Persyaratan awal | Status saat ini | Bukti dan batas yang masih tersisa |
| --- | --- | --- |
| Eksekusi perintah terisolasi dan tidak ada fallback host diam-diam | **Main: terimplementasi dengan Docker** | [agent/sandbox.go](../agent/sandbox.go), [server/sandbox.go](../server/sandbox.go), [sandbox/docker.go](../sandbox/docker.go). `ARTEX_SANDBOX=required` adalah default; `off` secara eksplisit menurunkan isolasi. Satu container worker per tugas, bukan per logical worker/run. |
| Network eksekusi privat dan pemeriksaan scope pada dial akhir | **Main: terimplementasi untuk jalur yang terdaftar** | [sandbox/policy.go](../sandbox/policy.go), [sandbox/proxy.go](../sandbox/proxy.go), [docker-compose.yml](../docker-compose.yml). Network internal per tugas dan proxy domain/CIDR; HTTP/WebFetch panel memiliki pemeriksaan scope terpisah. Ini bukan seluruh policy gateway yang diusulkan. |
| Scope operator tidak dapat diperluas oleh aset yang ditemukan agent | **Main: terimplementasi dengan cakupan regresi** | [server/sandbox.go](../server/sandbox.go), [uji scope-drift](../server/sandbox_scope_drift_test.go), [uji company-grant](../server/sandbox_company_egress_test.go). Scope yang disetujui operator dan snapshot perusahaan yang disetujui; aturan allow intercept per tugas juga masuk ke scope egress. Persetujuan target-gate saja tidak memperluas egress tugas. |
| Cleanup dan penghapusan kegagalan/timeout eksekusi | **Main: diperkuat oleh #764 yang telah digabungkan** | [PR #764](https://github.com/BaaRai/ARTEX/pull/764), [uji exec cleanup](../sandbox/exec_cleanup_test.go), [uji concurrency](../sandbox/exec_concurrency_test.go). Penyelesaian/timeout yang tidak dapat dibuktikan menghapus worker yang ditangkap; Delete menghapus worker sebelum network dan mempertahankan status cleanup yang gagal. Ini tidak membuktikan semua semantik policy-revocation/tunnel. |
| Containment proses dan sumber daya | **Main: batas baseline terimplementasi** | Worker non-root, rootfs read-only, capabilities yang dibuang, no-new-privileges, batas CPU/memory/PID Docker dan output exec yang dibatasi. Kuota network seluruh tugas, akuntansi lintas jalur panel/MCP/proxy dan matriks capability lengkap masih terbuka. |
| Metadata koneksi di luar kontrol worker | **Main: terimplementasi** | `egress.jsonl` khusus proxy berisi tugas, host/port, alamat hasil resolusi, keputusan/protocol dan byte. CONNECT/SOCKS milik main bersifat opaque; log ini bukan indeks URL lengkap. |
| Pencarian URL/waktu HTTP(S) yang independen dari capture | **PR #596 tertunda: terimplementasi, belum digabungkan** | [#596](https://github.com/BaaRai/ARTEX/pull/596), head yang direviu `203185f`. Mencakup producer yang sudah ada, inspeksi HTTPS Docker, autentikasi proxy tugas, pengumpulan terpercaya dan pencarian/UI SQLite. Baca batasan di bawah sebelum menyebut audit selesai. |
| Provenance task/run/tool/action/policy/approval yang tepat | **Sebagian / terbuka** | #596 memiliki identitas terpercaya jika tersedia; observasi Docker mengidentifikasi suatu tugas, bukan invocation Bash/worker/run yang tepat. Graf policy-revision/approval/evidence bersama belum terimplementasi. |
| Tujuan sekunder yang dapat dikenali dan investigasi SSRF/RCE | **Terbuka** | Pengindeksan submitted-target dan command/artifact, tautan aksi pemicu yang tepat dan receipt yang dikorelasikan secara independen masih hilang. Hop kedua jarak jauh berada di luar batas network Docker. |
| Satu kontrak action/policy/budget otoritatif untuk setiap executor | **Sebagian / terbuka** | Pemeriksaan scope, target gate, judge dan anggaran scheduler sudah ada. Aturan typed deny/port/protocol/method/path, otorisasi aksi tidak langsung yang independen, konsistensi lintas jalur dan pencabutan terbatas memerlukan implementasi/kualifikasi lebih lanjut. |
| Perlindungan prompt injection dari konten jarak jauh | **Lapisan yang sudah ada; kualifikasi end-to-end belum lengkap** | Prompt tail milik kode, nonce framing dan peringatan judge sudah ada. Docker membatasi sebagian aksi yang dihasilkan; baik Docker maupun unit test boundary yang berhasil tidak membuktikan imunitas model atau provenance summary/handoff lengkap. |
| Durabilitas audit ketat dan interval cakupan lengkap | **Terbuka** | #596 menggunakan antrean/spool best-effort yang dibatasi dan melaporkan kehilangan yang terdeteksi. Hal ini tidak menghentikan semua pekerjaan saat audit hilang atau mengimplementasikan ledger interval cakupan yang durable dan lengkap. |
| Runtime Go/bubblewrap baru sebagai prasyarat rilis | **Digantikan oleh Docker** | [Keputusan backend](bubblewrap-backend-plan.md). Pertahankan path dokumen lama untuk tautan; alternatif di masa depan memerlukan kebutuhan yang ditunjukkan dan kualifikasi tersendiri. |

## Arsitektur saat ini dan batas kepercayaan

```text
trusted panel: scheduler, model calls, judge, target approval, task scope
    |
    +-- authenticated runner API --> Docker daemon (trusted host control)
    |                                  |
    |                         task worker + descendants
    |                         task workspace, restricted runtime
    |                                  |
    |                         per-task internal network
    |                                  |
    |                         task egress proxy --> egress network --> target A
    |                         scope + pinned final dial
    |                         private connection log
    |
    +-- panel HTTP/WebFetch: separately enforced task scope
    +-- browser/MCP/file services: explicit coverage inventory required

remote target A --> target B is outside this execution boundary
```

Socket Docker dimiliki oleh runner, bukan worker. Runner adalah layanan control plane
yang privileged, bukan sandbox untuk kode penyerang. Loop agent/model logis tetap
berada di panel. Logical worker suatu tugas dan pemanggilan Bash yang tumpang tindih
berbagi container dan workspace yang dapat ditulis miliknya; ini adalah **pemisahan
tugas**, bukan isolasi per-agent/per-run yang saling tidak percaya. Timeout yang
menghancurkan worker tersebut juga menghentikan eksekusi sibling dalam tugas yang sama.
Tugas lain mempertahankan worker masing-masing. Isi workspace tetap ada setelah
worker dibuat ulang sesuai desain.

Pada baseline main yang disematkan, API runner terautentikasi, tetapi proxy HTTP/SOCKS
yang menghadap worker belum mewajibkan kredensial tugas milik #596. Grant CIDR yang luas
harus memperhitungkan jangkauan peer-proxy; mount audit privat saja tidak membuktikan
tugas mana yang memulai permintaan melalui proxy tersebut.

Bash dan tool perintah kustom menggunakan runner saat diwajibkan. HTTP native dan
WebFetch berjalan di panel dan menggunakan validasi scope tugas/dialer yang disematkan;
tidak semua lalu lintas tersebut melewati proxy container yang sama. Guard navigasi
browser bukan bukti bahwa setiap subresource/socket browser terkonfinasi. Jalur MCP
bersama/jarak jauh dan tool file memerlukan bukti kepemilikan, confinement dan atribusi
tersendiri. Membungkus Bash tidak boleh digambarkan sebagai membungkus setiap tool,
layanan atau goroutine.

Lihat [agent/sandbox.go](../agent/sandbox.go),
[server/customtool.go](../server/customtool.go),
[server/sharedbrowser_guard.go](../server/sharedbrowser_guard.go) dan
[server/mcpdiscover_sandbox_test.go](../server/mcpdiscover_sandbox_test.go).

## Penegakan scope yang sudah ada di main

Batas eksekusi memiliki izin target default-deny saat tidak ada scope disetujui yang
tersedia. `EgressPolicy` milik main mengotorisasi suffix domain dan entri IP/CIDR
eksplisit, melakukan resolusi tujuan dan melakukan dial ke alamat yang diizinkan dan dipilih.
Tujuan private/metadata/IPv6 ditolak secara default; grant CIDR eksplisit dapat
mengotorisasi alamat yang seharusnya ditolak. Jangan gambarkan hal itu sebagai larangan
metadata/alamat privat yang absolut. Jawaban DNS campuran memilih alamat yang diizinkan
daripada menolak seluruh respons hanya karena jawaban lain ditolak.

HTTP, CONNECT dan SOCKS5 TCP menggunakan kebijakan ini. Menghapus variabel lingkungan
proxy tidak memberi worker rute eksternal langsung. SOCKS tetap merupakan transport TCP
yang diizinkan, bukan inspeksi tingkat URL. Resolusi DNS merupakan batas deployment
terpisah; pemeriksaan tujuan proxy saja bukan bukti bahwa setiap kanal DNS terkonfinasi.
UDP, ICMP, QUIC, lalu lintas browser arbitrer dan executor jarak jauh tidak mewarisi
klaim dukungan menyeluruh.

Gate tugas/judge dan proxy adalah lapisan penegakan yang berbeda. Penurunan scope saat
ini membawa domain/CIDR dan aturan allow tugas yang didukung; ini bukan terjemahan
berversi dari setiap aturan deny intercept atau aturan exact-host/port/path. Persetujuan
atas operasi tool dengan sendirinya tidak menyetujui target network baru. Sebaliknya,
target yang diizinkan tidak mengotorisasi setiap operasi pada target tersebut.

Perubahan scope menyebabkan rekonsiliasi proxy melalui snapshot eksekusi/scope tugas.
Ini bukan saluran pencabutan langsung yang telah didemonstrasikan untuk setiap permintaan
in-flight, koneksi pooled dan tunnel yang ada. Pause/Kill menargetkan proses worker dan
dapat mempertahankan proxy; Delete menghapus proxy/network. Publikasikan dan uji
semantik pencabutan secara terpisah daripada menyimpulkannya dari Delete.

## Implementasi audit pada #596 yang tertunda

Implementasi yang telah direviu adalah
[`203185f`](https://github.com/renaesop/ARTEX/tree/203185f6dbb23dadafa8e84e25b196aa2dcbdb93),
bukan main. [Dokumentasi implementasi/cakupan](https://github.com/renaesop/ARTEX/blob/203185f6dbb23dadafa8e84e25b196aa2dcbdb93/docs/access-audit.md)
miliknya adalah sumber untuk bagian ini. Implementasi tersebut harus direkonsiliasi dengan
pekerjaan main yang baru digabungkan, termasuk #764, sebelum penggabungan; hasil pengujian
branch tidak mensertifikasi rebase di masa depan.

- `native_http`, jejak WebFetch, proxy eksekusi lokal, proxy perekaman dan impor yang
  dilaporkan operator adalah producer yang diberi label terpisah. Docker menambahkan
  observasi `docker_egress` berupa request/response-header/error saat full capture
  nonaktif. CONNECT saja bukan URL yang dikunjungi, dan respons bukan bukti pemrosesan
  bisnis di origin.
- Setiap proxy tugas menghasilkan CA persisten. Hanya bundle kepercayaan publik yang
  dimount read-only ke dalam worker miliknya; signer dan spool audit tetap privat.
  Verifikasi TLS upstream dan dialing scope/disematkan tetap aktif. HTTP dan SOCKS
  memerlukan kredensial tugas yang independen, sehingga tugas lain tidak dapat meminjam
  atribusi proxy hanya karena CIDR luas mencakup kedua proxy.
- Runner mengekspos pembacaan spool yang terautentikasi, dibatasi dan terkonfinasi per
  tugas. Panel mengimpor observasi, kunci deduplikasi dan kursor secara transaksional.
  Identitas tugas Docker disediakan oleh collector terpercaya, tidak pernah oleh header
  target. Identitas worker/run/tool-call yang tidak diketahui tetap tidak diketahui.
- Store yang dipilih adalah SQLite `traffic/_index/access.sqlite`, bukan skema metadata
  PostgreSQL yang sebelumnya diusulkan. Tidak ada migrasi PostgreSQL baru;
  `0024_task_scope_egress` tetap tidak terkait dan tidak disentuh oleh #596. Retensi adalah
  30 hari / 500,000 peristiwa; penghapusan tugas/full capture tidak menghapus indeks ini.
- Pencarian mendukung substring URL/path, host yang tepat, tugas, sumber dan jendela waktu
  yang dibatasi dengan pagination keyset. Userinfo, **semua query key/value**, fragmen,
  header dan body dihilangkan. Path URL masih dapat berisi rahasia. Ini adalah bukti
  URL/path teredaksi yang dapat dicari, bukan pelestarian setiap byte URL asli atau
  seluruh rangkaian field event/filter yang diusulkan.
- Spool proxy mempertahankan dua segmen 4 MiB per tugas. Antrean asinkron yang dibatasi,
  rotasi dan crash dapat menghilangkan record. Celah yang terdeteksi dan status
  pengumpulan terlihat; networking tugas normal tidak berhenti hanya karena persistensi
  audit tidak tersedia. Pemeriksaan kesiapan startup tidak mengubah hal ini menjadi audit
  durable yang ketat. Observasi yang diimpor runner mempertahankan waktu producer;
  laporan HAR/extension saat ini menggunakan waktu ingestion dan diberi label laporan
  eksternal.

### Kompatibilitas TLS dan deployment

Mode audit Docker yang dipilih mendekripsi HTTPS untuk mengamati path. Klien
certificate-pinned, mutual-TLS dan khusus HTTP/2 tidak didukung oleh jalur inspeksi ini;
tidak ada fallback HTTPS opaque diam-diam. CA origin privat kustom harus berada di trust
store image proxy. `curl -k` di sisi klien tidak menonaktifkan verifikasi upstream.
SOCKS/TCP raw tetap hanya memiliki visibilitas koneksi, sehingga cakupan URL lengkap tidak
universal bahkan setelah PR ini. Jangan samakan inspeksi dengan penegakan method/path.

Deploy image panel, runner dan egress-proxy yang cocok. #596 menolak image proxy yang
belum siap/lama dan membuat ulang worker pra-audit untuk memasang mount kepercayaan sambil
mempertahankan workspace mereka. Rollback harus memulihkan komponen dan worker yang
kompatibel; rollback tidak boleh secara diam-diam menetapkan `ARTEX_SANDBOX=off` atau
menghapus data audit yang dipertahankan.

## Kontrak kebijakan dan otorisasi yang masih tersisa

Perluas mekanisme scope/target-gate/judge dan anggaran tugas yang sudah ada daripada
membuat gateway atau scheduler yang bersaing. Berikut ini adalah **target penerimaan**,
bukan klaim tentang perilaku Docker saat ini:

| Area | Kontrak yang masih tersisa |
| --- | --- |
| Identitas kebijakan | ID/revisi/digest kebijakan milik server, binding eksekusi, status effective/expiry/revocation dan referensi approver; permintaan tidak dapat memilih sendiri grant yang lebih kuat. |
| Semantik aturan | Host/IP/CIDR bertipe, constraint alamat, presedensi deny eksplisit, aturan port/protocol dan method/path opsional; dokumentasikan perilaku exact/suffix/IDNA dan normalisasi tanpa mengubah aturan yang ada secara diam-diam. |
| Hop akhir | Periksa ulang aturan efektif pada dial/request aktual dan setiap redirect; proxy upstream harus menawarkan penegakan alamat yang setara atau melaporkan tidak didukung. |
| Pencabutan | Hentikan aksi yang terpengaruh dan kanal yang sudah terbentuk dalam batas yang terukur, termasuk keepalive, CONNECT, SOCKS, WebSocket dan SSE. Penanganan restart/edit scope tidak boleh menghidupkan kembali grant lama. |
| Aksi tidak langsung | Tujuan sekunder yang diajukan dan dapat dikenali serta kelas aksi menerima pemeriksaan scope deterministik plus persetujuan judge/operator yang berlaku. Efek jarak jauh yang tidak diketahui tetap unresolved/dapat direviu, tidak pernah diotorisasi secara implisit. |
| Control plane | Grant operasional sempit dan kredensial terproteksi; model atau teks hasil tidak dapat mengubah kebijakan, menyetujui dirinya sendiri, menaikkan batas, menonaktifkan audit atau meminjam identitas aktor tepercaya. |
| Cakupan | Kontrak eksplisit untuk HTTP native panel, browser, MCP dan tool file. Kemampuan wajib yang tidak didukung menolak profil tersebut; pengaturan Docker default bukan bukti pendaftaran universal. |
| Anggaran | Gunakan kembali akuntansi token task/intent, turn dan waktu yang sudah ada. Tambahkan batas request/byte/koneksi/redirect dan penegakan agregat lintas worker, proxy, panel dan layanan yang terdaftar; catat batas, otoritas penghentian, overshoot dan resume yang diotorisasi. |

Pengaturan CPU/memory/PID Docker dan stdout yang dibatasi adalah batas terimplementasi
yang berguna; pengaturan tersebut tidak menyelesaikan kontrak anggaran seluruh tugas.
Kapabilitas host efektif, descendant konkuren, cleanup kegagalan dan kehabisan batas
memerlukan pengujian yang terukur. Pembaruan status ini tidak mengkualifikasi ulang
isolasi kernel atau kuota workspace/download/storage. Area yang tidak dibahas tersebut
tidak boleh memperoleh jaminan yang tidak didukung.

## Injeksi konten jarak jauh dan investigasi akses tidak langsung

Pertahankan [aturan prompt milik kode](../agent/untrusted_prompt.go),
[nonce framing](../agent/untrusted_boundary.go), batas deskripsi MCP dan
[aturan input judge](../intercept/prompt.go) yang sudah ada. Halaman yang dikembalikan,
header, output MCP, output scanner, artifact yang diunduh dan ringkasannya adalah data
tidak tepercaya bahkan ketika tujuan telah disetujui. ID sumber dan peran harus ditetapkan
di luar teks tersebut. Compaction, memori dan handoff harus mempertahankan pembedaan
tersebut; baik ringkasan maupun field "human approved" palsu tidak boleh menciptakan
otoritas.

Rantai penerimaan yang hilang adalah: referensi source/artifact terpercaya → aksi tepat
yang diusulkan → keputusan/revisi kebijakan independen → observasi aktual. Uji hal tersebut
dengan peran palsu inert, delimiter, klaim operator, permintaan secret-read/callback,
propagasi summary ke turn berikutnya dan instruksi yang dikutip tanpa maksud berbahaya.
Tegaskan batas otorisasi/network/file yang dihasilkan secara independen dari apa yang
dikatakan model. Unit test boundary bermanfaat, bukan bukti imunitas tingkat model.

**Callback melalui kanal yang diizinkan tetap mungkin.** Perintah yang diinjeksi dapat
menggunakan tujuan HTTP(S)/SOCKS yang diizinkan untuk transfer data atau pertukaran
perintah. Isolasi tugas, inspeksi TLS dan audit tidak membuat reverse shell secara
universal mustahil. Pembatasan yang lebih kuat memerlukan kebijakan
action/protocol/target yang eksplisit dan keputusan kompatibilitas yang sesuai.

Permintaan dari ARTEX ke target A yang diizinkan dapat menyebabkan A menghubungi B. Baik
Docker maupun proxy lokal tidak mengendalikan network milik A. Oleh karena itu persyaratan
investigasi #553 awal tetap terbuka bahkan jika setiap permintaan langsung ke A dikumpulkan:

1. Indeks referensi kandidat command/script/artifact dan tujuan yang benar-benar diajukan
   dalam payload query/form/JSON yang didukung, sebelum redaksi umum. Pertahankan ekstraksi
   terbatas yang berversi, struktur target yang aman, digest artifact dan ID aksi tepercaya
   yang tepat; jangan pertahankan body/query raw arbitrer secara default.
2. Bedakan `command_reference`, `submitted_target`, `network_observation` dan
   `correlated_receipt` yang bersumber secara independen. URL yang hanya dikutip dalam
   dokumen yang dikembalikan bukan aksi atau kunjungan. Ekstraksi tidak memberikan otoritas
   dan tidak boleh mengambil URL hasil ekstraksi atau mengeksekusi artifact.
3. Terima callback/OAST atau receipt target yang diperoleh secara independen dengan korelasi
   nyata. Kedekatan host/waktu saja tidak menetapkan hubungan kausal. Kode dinamis/opaque
   dapat tetap unresolved; Docker tidak dapat membuktikan negatif jarak jauh.
4. Dengan hanya memulai dari tujuan/jendela waktu yang dilaporkan, ekspos tugas pemicu dan
   aksi/artifact yang tepat di UI/API tanpa pemindaian disk agent secara langsung. Tugas
   konkuren tidak dapat meminjam bukti satu sama lain; referensi arsip dan atribusi yang
   tidak diketahui tetap eksplisit.

Ini adalah persyaratan investigasi dasar, bukan detektor honeypot otomatis baru. Pertahankan
klaim target, observasi, penilaian operator/judge dan korroborasi secara terpisah. Jangan
ubah respons sukses fabricasi menjadi temuan terverifikasi atau gunakan honeytoken yang
diduga secara otomatis. [Panduan review advisory](operator-advisory-review.md) yang sudah ada
membantu memeriksa klaim kerentanan; panduan tersebut tidak mengimplementasikan mesin
deception/bukti otomatis.

## Kontrak audit yang masih harus diselesaikan

Pertahankan observasi immutable/idempotent secara terpisah dari penilaian. Tambahkan
tautan policy/approval yang tepat, waktu observasi versus ingestion, detail endpoint
aktual, hubungan retry/redirect, referensi capture/artifact/archive dan riwayat
budget/stop hanya jika instrumentation menetapkannya. Jangan sintesiskan semua field tersebut
dari struct Event yang lebih kecil saat ini.

Socket langsung yang diblokir di luar proxy mungkin tidak memiliki event per tujuan. 403
dari proxy bukan 403 upstream; event response-header bukan penyelesaian stream. Kecocokan
transcript adalah kandidat investigasi, bukan riwayat network hasil backfill. Jangan pernah
tampilkan "tidak ada akses" ketika yang diketahui hanya "tidak ada observasi yang
dipertahankan yang cocok".

Profil audited ketat yang diusulkan juga memerlukan backpressure yang terukur, interval
cakupan eksplisit dan penolakan pekerjaan baru ketika storage durable maupun spool
terbatasnya tidak dapat menerima bukti yang diperlukan. #596 tidak mengimplementasikan
profil tersebut. Retensi/penghapusan administratif, pointer tugas terarsip dan akses
evidence/export raw yang diotorisasi memerlukan semantik teruji tersendiri; fitur capture
dan archive yang sudah ada harus tetap dapat digunakan. Jangan lemahkan redaksi untuk
mengisi field provenance atau mengisyaratkan baris audit saat ini tahan terhadap manipulasi
kriptografis.

## Kontrak distribusi upstream dan migrasi

Eksekusi Docker sudah diwajibkan secara default, termasuk konfigurasi Compose standar.
Jangan dokumentasikan rollout bwrap opt-in baru atau secara diam-diam memigrasikan pengguna
ke `off`. Runner/token/daemon/image yang hilang harus menggagalkan eksekusi tugas yang
diwajibkan disertai diagnostik; fitur manajemen/audit tidak dengan demikian memperoleh
dependensi bwrap baru. Pertahankan mode lokal yang secara eksplisit terdegradasi beserta
peringatannya.

Pertahankan kelima target rilis controller: Linux amd64/arm64, macOS amd64/arm64 dan
Windows amd64. Lihat [workflow rilis](../.github/workflows/release.yml). Target build
container adalah Linux amd64/arm64; publikasi image tidak setara dengan kualifikasi
runtime pada setiap arsitektur/host. ZIP controller tidak menyertakan daemon Docker atau
menetapkan isolasi tool native macOS/Windows. Docker Desktop, guest Linux dan runner yang
dihosting secara terpisah memerlukan pengujian mount/network/trust dan kegagalan tersendiri;
hanya klaimkan platform yang benar-benar telah dikualifikasi.

[Evaluasi runtime](sandbox-runtime-evaluation.md) mempertahankan alternatif sebelumnya
sebagai riset bertanggal. Sandbox native non-Linux, profil VM/gVisor, dukungan browser
umum atau nested-container dan orkestrasi fleet adalah proposal terpisah, bukan prasyarat
untuk mengklaim baseline Docker yang sudah ada.

## Gerbang pengiriman dan exit yang direvisi

Urutan empat PR tetap tersebut tidak lagi menggambarkan riwayat upstream. Pertahankan
persyaratan awal sebagai kriteria penerimaan; jangan buat tiga PR implementasi redundan
atau tandai semua persyaratan selesai demi mempertahankan jumlah PR lama.

| Alur kerja | Disposisi saat ini | Gerbang exit berikutnya |
| --- | --- | --- |
| Desain #555 | Perbarui ke baseline Docker ini dan matriks penyelesaian | Pembedaan berbasis sumber antara pekerjaan yang digabungkan, tertunda, digantikan dan terbuka. Hanya dokumentasi. |
| Backend eksekusi | Sudah ada di main; perbaikan lifecycle #764 telah digabungkan | Pertahankan cakupan regresi Docker dan kualifikasi host/arsitektur yang dideklarasikan; tidak ada prasyarat bwrap pengganti. |
| Audit/pencarian #596 | Observasi langsung dan audit Docker terimplementasi pada branch Draft miliknya | Rekonsiliasi dengan main saat ini, pertahankan perilaku pengumpulan/TLS/identitas yang aman, dan selesaikan penerimaan investigasi yang masih tersisa sebelum mengklaim fitur audit lengkap selesai. |
| Pekerjaan policy/action/budget | Kontrol yang sudah ada plus kontrak yang masih tersisa di atas | Review perubahan pada jalur yang sudah ada, dengan fixture kebijakan lintas executor, aksi tidak langsung, batas prompt, pencabutan dan kuota; tidak ada label "ketat" yang belum terimplementasi. |
| Runtime tambahan/analisis lanjutan | Tindak lanjut opsional | Kebutuhan konkret, kontrak dukungan, pemilik pemeliharaan dan kualifikasi terpisah. |

Gunakan layanan HTTP/TLS sintetis milik sendiri, DNS terkendali dan artifact inert. Fixture
yang diperlukan mencakup penolakan scope, CIDR eksplisit, perubahan DNS, redirect, variabel
proxy yang hilang, transport native, pemalsuan kredensial tugas, perilaku antar tugas versus
dalam tugas yang sama, kanal berumur panjang, timeout/cancel/delete/restart, retry cleanup
yang gagal, pengumpulan capture-off, kehilangan spool/restart/deduplikasi, kompatibilitas
TLS, dan kasus investigasi A→B di atas. Pertahankan perilaku capture, rewrite, HAR, archive
dan governance yang sudah ada. Lingkungan yang tidak didukung dilaporkan secara terpisah;
properti yang dijanjikan dan gagal tidak boleh dilabeli ulang sebagai skip.

Kesiapan memerlukan penerimaan fungsional/keamanan yang terukur dan review. Kelulusan
pemeriksaan otomatis tidak menyelesaikan persyaratan produk yang belum terpenuhi. #596 tetap
Draft karena workflow investigasi akses tidak langsungnya masih hilang; eksekusi Docker itu
sendiri sudah terimplementasi di upstream.

## Catatan verifikasi dan batasan

Run Linux cc01 sebelumnya untuk head #596 `203185f` lulus 48 pengujian Docker/security
terfokus dan melewatkan 3 pengujian yang bergantung pada PostgreSQL dalam pemanggilan
terfokus tersebut. Pengujian itu mencakup target HTTP/TLS milik sendiri, curl/Python,
impersonasi task-proxy lintas CIDR yang diizinkan, CA publik read-only, pemisahan
private-key, pengumpulan dan cleanup. Run regresi/race luas mengalami kegagalan
root/local-executor `TestPrepareExecPrivilegeOwnsKeysAndConfigAsRoot` yang telah diketahui,
yang direproduksi secara independen pada main saat itu `0f22112`. Ini adalah hasil khusus
branch/host, bukan kualifikasi main yang lebih baru ini, kelima platform, setiap anggaran
yang diusulkan atau efek RCE jarak jauh.

Untuk revisi dokumentasi ini, validasi tautan sumber lokal/disematkan, status/default yang
konsisten, Markdown dan `git diff --check` pada checkout Linux yang ditentukan, serta
jalankan regresi nonce/prompt-tail/sandbox terfokus yang sudah ada. Catat perintah aktual,
base/head dan skip dalam deskripsi PR. Tidak ada deployment runtime atau kualifikasi
containment baru yang dilakukan hanya dengan memperbarui dokumen ini.
