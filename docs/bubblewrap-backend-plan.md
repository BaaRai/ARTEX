# Keputusan backend eksekusi: Docker menggantikan rencana bubblewrap

Status: **prasyarat implementasi Go/bubblewrap sebelumnya sudah digantikan**.
Diselaraskan pada 2026-12-02 terhadap main
[`8f91643`](https://github.com/BaaRai/ARTEX/tree/8f91643).
Nama file historis ini dipertahankan agar tautan PR/issue yang sudah ada tetap berfungsi.
Dokumen pendamping: [desain scope/audit dan matriks penyelesaian](managed-execution-scope-and-audit.md).

## Keputusan

Gunakan dan perkuat backend Docker yang sudah disediakan upstream. Jangan tambahkan
binary `bwrap` eksternal, supervisor/private bridge kedua, atau dependensi pemilihan runtime
baru hanya untuk menerapkan rencana lama secara harfiah. Kebutuhannya adalah batas
eksekusi yang dikelola; Docker memenuhi sebagian besar kebutuhan itu dengan
implementasi yang berbeda. Docker tidak otomatis memenuhi setiap kebijakan, audit,
otorisasi tindakan, atau kebutuhan platform yang diusulkan.

Rencana sebelumnya masih tersedia di
[revisi desain sebelumnya](https://github.com/renaesop/ARTEX/blob/bd3547a3d65a609a2d5483a3593ce1113f7c8de7/docs/bubblewrap-backend-plan.md).
Rencana itu adalah catatan historis, bukan instruksi untuk mengganti default Docker saat ini. Backend alternatif di masa depan memerlukan kebutuhan konkret yang belum terpenuhi dan persetujuan terpisah.

## Batas eksekusi yang telah diimplementasikan

[Konfigurasi Compose](../docker-compose.yml) dan
[kontrak mode sandbox](../sandbox/types.go) di main secara default memakai `ARTEX_SANDBOX=required`.
`off` adalah mode degradasi eksplisit yang disertai peringatan, bukan fallback ketika Docker gagal.
Panel melakukan autentikasi ke `artex-runner`; runner mengendalikan Docker melalui socket miliknya.
Worker tidak menerima socket tersebut maupun bearer token runner.

Untuk setiap task, [DockerBackend](../sandbox/docker.go) membuat:

- Satu container worker untuk eksekusi perintah task tersebut, termasuk logical worker
  yang berjalan bersamaan. Worker berjalan sebagai UID/GID 10001, dengan root filesystem read-only,
  semua capability di-drop, no-new-privileges, workspace task, dan tmpfs terbatas.
  Baseline main memasang workspace tersebut; #596 yang masih tertunda hanya menambahkan
  bundle CA publik sebagai file mount read-only tambahan.
- Satu jaringan internal task. Worker tidak terpasang ke jaringan eksternal secara umum.
- Satu egress proxy yang terpasang ke jaringan internal task dan jaringan egress.
  Proxy ini menegakkan scope domain/CIDR yang disetujui dan mem-pin dial upstream.
  Direktori auditnya tidak di-mount ke worker.

Panggilan model, penjadwalan, persetujuan, dan logical agent loop tetap berada di panel.
HTTP/WebFetch panel memakai pemeriksaan task-scope terpisah. Browser, MCP, dan layanan file
harus dievaluasi berdasarkan jalur eksekusi aktualnya, bukan dinyatakan terisolasi hanya
karena Bash memakai Docker. Pemisahan tingkat task tidak menjadikan proses di dalam task yang sama
sebagai peer yang saling tidak tepercaya dengan kredensial/workspace privat per run.

## Kontrak dan batasan yang ada

| Area | Implementasi main | Batas penerimaan yang tersisa |
| --- | --- | --- |
| Runner API | Health, exec, kill, dan delete dengan autentikasi Bearer; argv, cwd, environment yang difilter, timeout, dan field scope yang terstruktur | Ini adalah API aktual di [runner.go](../sandbox/runner.go) dan [types.go](../sandbox/types.go), bukan API policy/capability/session berversi yang dulu diusulkan. |
| Admission | Pemeriksaan mode required gagal tanpa runner/Docker yang dapat dipakai; tidak ada fallback eksekusi lokal otomatis | Diagnosis untuk image, kredensial, jaringan, dan capability host efektif yang hilang; keberhasilan startup saja tidak membuktikan semua properti isolasi terpenuhi. |
| Batasan worker | Memori 2 GiB, 2 CPUs, batas PID 512; output exec dibatasi oleh runner | Pengaturan ini berlaku di tingkat container dan dipakai bersama oleh eksekusi sibling. Pengaturan ini bukan anggaran jaringan task end-to-end maupun pencatatan agregat untuk pekerjaan panel/MCP. |
| Batasan proxy | Memori 256 MiB, 0.5 CPU, batas PID 128 | Catat biaya proxy secara terpisah; saturasi audit/network dan perilaku kegagalan masih memerlukan kontrak eksplisit. |
| Egress | TCP HTTP/CONNECT/SOCKS dengan pemeriksaan scope dan alamat akhir | CONNECT/SOCKS di main bersifat opaque. Tidak ada jaminan lanjutan berupa translasi kebijakan port/protocol/path/explicit-deny yang lengkap, pendaftaran browser/MCP universal, atau pencabutan live-policy yang segera. |
| Bukti | JSONL koneksi milik proxy | Audit URL lengkap, kredensial task-proxy, mount CA, dan pengumpulan terautentikasi masih tertunda di #596, bukan di baseline main ini. |
| Identitas | Container/network/workspace yang terikat pada task, environment eksekusi yang difilter | Worker independen yang bermusuhan di dalam satu task tidak terisolasi secara terpisah; atribusi run/tool-call yang tepat memerlukan korelasi tepercaya tambahan. |
| Pemeliharaan | Image runner/worker/proxy yang ada dan integrasi Go/Docker | Lanjutkan pembaruan dependensi/image, pengujian batas efektif, dan rollback yang kompatibel. Jangan tambahkan kualifikasi paket/versi bwrap sebagai blocker rilis duplikat. |

Pengaturan CPU/memory/PID diterapkan melalui pembuatan container Docker sebelum
perintah dieksekusi. Matriks dukungan tetap harus memverifikasi bahwa host tertentu
benar-benar menegakkan pengaturan tersebut. Anggaran task/intent token, turn, dan wall-clock yang ada
tetap menjadi acuan utama; gunakan ledger anggaran tersebut daripada memperkenalkan pencatatan yang bersaing.
Kontrak anggaran yang lebih besar ada di
[desain utama](managed-execution-scope-and-audit.md#remaining-policy-and-authorization-contract).

## Pekerjaan lifecycle yang kini telah digabungkan

[PR #764](https://github.com/BaaRai/ARTEX/pull/764) telah digabungkan pada baseline ini.
PR ini membuat perubahan lifecycle task menjadi serial, menolak penyelesaian exec yang belum terbukti, menghapus
worker yang tepat setelah timeout/cancellation/failure, menjaga worker pengganti
dari cleanup yang tertunda, dan menghapus worker sebelum menghapus jaringannya.
Penghapusan yang gagal mempertahankan identifier agar dapat dicoba ulang.

Penghapusan seluruh container juga menghentikan eksekusi sibling untuk task tersebut, sambil
mempertahankan workspace task itu dan membiarkan worker task lain apa adanya. Pause/Kill dapat
memakai pemindaian proses berdasarkan UID dan mempertahankan proxy/network; jalur deletion adalah
operasi yang berbeda. Jangan ubah pengujian pembersihan proses menjadi klaim bahwa setiap
tunnel proxy yang ada dicabut secara sinkron oleh edit scope. Pencabutan scope,
channel yang berumur panjang, dan kegagalan control-plane/policy tetap menjadi kasus pengujian eksplisit.

Regresi terkait: [pembersihan exec](../sandbox/exec_cleanup_test.go),
[konkurensi](../sandbox/exec_concurrency_test.go),
[retry delete/kill](../sandbox/docker_cleanup_test.go),
[containment Docker nyata](../sandbox/docker_e2e_test.go), dan
[implementasi exec wrapper](../cmd/artex-exec-wrap/main.go).

## Kompatibilitas dan kualifikasi

Pertahankan lima target rilis controller dan build container Linux amd64/arm64 di
[workflow rilis](../.github/workflows/release.yml). Keduanya adalah kontrak build,
bukan bukti isolasi native Windows/macOS. Container Linux di
Desktop/VM/remote daemon menjalankan tool Linux; pembagian host, kredensial, mount,
jaringan, restart/revocation, dan batas efektif memerlukan pengujian terpisah.

Hasil Docker cc01 x86_64 sebelumnya adalah bukti terbatas yang berguna untuk
branch yang diuji, bukan sertifikasi ARM64/Desktop/fleet. Pembaruan dokumentasi tidak
memperluas matriks dukungan tersebut. Perbandingan kernel/VM dan desain kuota storage
tidak diperluas dalam revisi ini, dan tidak ada jaminan baru yang diklaim dalam area tersebut.

Tradeoff kompatibilitas jaringan tetap dinyatakan secara eksplisit: tujuan yang disetujui dapat
membawa callback atau eksfiltrasi data bahkan setelah aksi yang diinjeksi dibatasi.
Docker dan logging URL tidak menjanjikan pencegahan reverse-shell. Pembatasan aksi
atau protokol yang lebih kuat memerlukan kebijakan yang ditinjau terpisah dan pengujian kompatibilitas.

Untuk #596 yang masih tertunda, deploy image panel/runner/proxy yang cocok dan pertahankan
mount public CA khusus per task serta kredensial proxy independennya. Client dengan pinning, mTLS, dan
HTTP/2-only tidak dapat memakai jalur inspeksi HTTPS miliknya; SOCKS tetap opaque.
Rollback memulihkan komponen yang kompatibel, bukan eksekusi tanpa sandbox, dan mempertahankan
data audit yang disimpan.

## Pekerjaan tersisa pengganti PR backend kedua

1. Selaraskan dan selesaikan penerimaan audit/investigasi #596, termasuk bukti
   action/artifact yang tepat dan bukti tujuan sekunder; jangan sebut kode Draft miliknya
   sudah digabungkan atau perlakukan metadata koneksi sebagai bukti URL lengkap.
2. Perluas scope/gates saat ini dengan kontrak policy, indirect-action, budget,
   trusted-provenance, dan revocation yang tersisa di desain utama.
3. Pertahankan regresi Linux sintetis untuk variabel proxy yang hilang, akses lintas task,
   cleanup yang gagal, restart, efek timeout terhadap sibling, channel yang berumur panjang,
   tekanan output, dan batas sumber daya efektif. Kualifikasi platform tambahan
   hanya dengan pengujian platform aktual.

Urutan empat PR yang semula sudah tidak dipakai. Implementasi Docker yang ada dan #764 yang telah digabungkan
dihitung sebagai pekerjaan yang sudah diserahkan; pengujian dan pengemasan tetap mengikuti perilaku yang
divalidasi. Jangan buat ulang pekerjaan yang sudah selesai hanya untuk mempertahankan nomor slot perencanaan.
