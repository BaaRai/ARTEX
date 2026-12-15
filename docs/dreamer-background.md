# Dreamer: konsolidasi background dengan write-back kandidat

Bergantung pada penyimpanan/API/tampilan kandidat di #1255. Perubahan UI
terpisah menambahkan switch per task. Lapisan ini nonaktif secara default dan
mengekspos `GET`/`PUT /api/tasks/{id}/dreamer/settings` yang terotentikasi. GET
mengembalikan revision sebagai string desimal. PUT memerlukan revision yang
dibaca client, misalnya `{"enabled":true,"revision":"0"}`. Perubahan yang
konflik mengembalikan HTTP 409. Retry yang sudah sesuai dengan setting
tersimpan membiarkannya tidak berubah.

Service membaca record task yang ada dan menulis `task_dreamer_batches`, baris
processed-record dan usage miliknya sendiri, dan, untuk setiap kandidat dari
batch yang baru disimpan, satu node write-back di exploration graph milik task.
Batch kandidat hanya untuk review dan tetap di luar planner context dan input
task-tool. Request model tidak memiliki tool. Dreamer secara otomatis
menambahkan fakta yang belum terverifikasi atau intent terbuka ke task tanpa
persetujuan per kandidat. Ini dapat memengaruhi langkah berikutnya.
Menonaktifkan Dreamer menghentikan penambahan baru dan membiarkan kandidat,
fakta, dan intent yang sudah ada tetap di tempatnya.

## Pemrosesan dan batas

- Satu sequential worker per server, memeriksa sekali per menit. Hanya task
  yang berstatus started, running, unpaused, dan unqueued yang memenuhi
  syarat; task yang settling/deleting tidak memenuhi syarat.
- Lease PostgreSQL mencegah dua server memproses task yang sama secara
  bersamaan. Setiap task menunggu minimal lima menit antar percobaan, dengan
  maksimal 48 percobaan per hari database. Restart atau mengalihkan switch
  tidak mereset budget ini.
- Satu pass membaca hingga 20 record aktivitas eligible yang belum diproses,
  plus hingga empat fakta terbaru. Pembacaan source dan excerpt dibatasi.
  Record thinking/usage dan output Dreamer dikeluarkan sebelum window
  selection dan charging budget. ID yang sudah diproses dipertahankan agar ID
  lebih rendah yang commit terlambat tetap dibaca. Ini adalah cakupan
  inkremental, bukan jaminan bahwa semua record historis sudah diproses.
- Kredensial task yang tersimpan dan pola kredensial umum dihapus sebelum
  model melihat data. Excerpt menggunakan proyeksi safe-text yang sudah ada,
  termasuk penghilangan kode. Kualifikator confidence, source, dan provenance
  fakta tetap terpisah dari ringkasan yang terpotong. Kegagalan membaca
  kredensial membuat pass fail closed.
- Gunakan profil task tersimpan saat ini, atau profil global tersimpan ketika
  task tidak memilikinya. Konfigurasi model yang hanya berasal dari
  environment tidak dipakai oleh prototipe ini. Guarded model client
  mempertahankan destination policy yang sudah ada. Tidak ada failover model
  otomatis, pause task, atau mutasi budget task.
- Satu completion per pass tanpa retry provider, dengan deadline dua menit
  dan request output 4096-token. Usage, termasuk completion yang ditolak,
  dicatat di ledger Dreamer terpisah. Kegagalan operator/model membiarkan
  record tidak terkonsumsi dan kandidat yang sudah ada tetap utuh.

## Pembatalan dan publikasi

Pass mewarisi konteks eksekusi task yang sudah ada hanya untuk pembatalan;
pass ini tidak memulai eksekusi task. Pause/stop pada task atau shutdown
server membatalkannya. Menonaktifkan Dreamer membatalkan generasi lease-nya.
Perubahan model yang dipilih diperiksa selama call dan sebelum publication.

Transaksi final mengunci task dan state Dreamer, memverifikasi lease yang
aktif, generasi enabled, dan status task, mengunci dan memeriksa ulang profil
model yang dipilih, lalu menyimpan batch kandidat, mempromosikan setiap
kandidatnya ke graph task, dan menandai record inputnya terkonsumsi secara
bersamaan. Respons stale/late tidak dapat menimpa data yang lebih baru atau
melewati history. Pass yang gagal diulang pada cadence normal, dengan tunduk
pada batas harian.

Snapshot source tetap menjadi artifact tampilan meskipun record asli kemudian
diedit atau dihapus. Hasil tersimpan pertama untuk input hash tetap immutable.

## Arsip dan restore

Arsip mencakup settings, jumlah token, ID aktivitas yang diproses, dan batch
kandidat. Restore menolak grup yang tidak lengkap dan menerima arsip lama
yang mendahului tabel-tabel ini. Lease aktif tidak dimasukkan ke paket.
Usage yang diterima setelah compaction disimpan di metadata arsip dan
ditambahkan ke jumlah tersimpan saat restore. Commit yang tidak pasti tidak
dapat dibebankan lagi melalui jalur ini.

## Write-back kandidat

Setiap kandidat dari batch yang baru disimpan dipromosikan ke exploration
graph task dalam transaksi publication yang sama. Pilihan dibuat saat lead
dihasilkan, berdasarkan kind kandidat itu sendiri:

| Jenis kandidat | Write-back |
| --- | --- |
| `candidate_fact` | node fakta (`confirmed`), membawa kutipan evidence-nya |
| `relation` | node fakta yang membawa `relation`, `from_fact_id`, dan `to_fact_id` |
| `advice` | node intent terbuka |

Node membawa `origin: dreamer` dan priority 5, mengikuti kontrak
`record_fact` dan `add_intent`. Fakta disimpan sebagai
`inferred`/`inference`/`unverified`: kandidat yang dipulihkan membuktikan apa
yang direkam, bukan bahwa suatu klaim benar. Intent melacak kembali ke origin
fact task melalui `derived_from`, seperti intent top-level yang dibuat
planner.

Write-back hanya terjadi ketika baris batch baru saja di-insert, sehingga
window input yang berulang tidak dapat menduplikasi node; kegagalan
write-back menyebabkan batch, node, dan cursor di-rollback bersamaan. Node hasil
write-back adalah node graph biasa: mereka muncul di `graph_overview` dan
`list_facts` seperti fakta atau intent lain, sementara batch kandidat tetap
menjadi artifact tampilan. Hanya switch Dreamer per task yang menjadi gate.

## Validasi

Tes menggunakan laporan sintetik dan fake provider. Tes mencakup perilaku
default-off, melewatkan task tidak aktif, lease yang bersaing, budget harian,
publication, commit aktivitas out-of-order, model fencing, pembacaan database
yang dapat dibatalkan, pengecualian kredensial/thinking, kegagalan provider,
disable/re-enable, pembatalan konteks task, dan perubahan model selama call.
Regresi write-back memeriksa bahwa batch yang dipublikasikan mempromosikan
satu node per kandidat, fakta confirmed untuk observasi dan link yang
dipulihkan, intent terbuka untuk catatan gap yang melacak ke origin fact,
bahwa window input yang berulang tidak dapat menduplikasi node dan bahwa
write-back yang tidak valid ditolak sebelum ada yang disimpan. Lapisan
tampilan secara terpisah memeriksa bahwa baik `graph_overview` maupun
`list_facts` tidak membaca batch kandidat.

Pemeriksaan ini menetapkan kontrak storage dan lifecycle, bukan kualitas
model atau efek apa pun pada autonomous planning. Guarded production client
diuji terhadap fixture HTTP loopback; tidak diperlukan target live atau call
ke provider eksternal.
