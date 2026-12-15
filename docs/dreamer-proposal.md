# Usulan: Dreamer untuk konsolidasi memori di latar belakang

Diskusi: [issue #1254](https://github.com/BaaRai/ARTEX/issues/1254).

> Dokumen ini mencatat usulan awal yang hanya untuk tampilan untuk #1255.
> Lihat [perilaku Dreamer saat ini](dreamer-background.md) untuk penambahan otomatis
> ke task dan hal yang tersisa setelah Dreamer dinonaktifkan.

Ruang lingkup: konsolidasi memori khusus tampilan. Kandidat disimpan terpisah dari
graf task dan ditampilkan di area Facts pada tab Broadcast. Kandidat tidak pernah masuk
ke konteks planner, tool task, atau trigger. Pemrosesan latar belakang dan opsi
pengaktifannya merupakan perubahan terpisah; library tetap dinonaktifkan secara default.

## Pembagian implementasi

1. **#1255, kandidat dan provenance:** refleksi tanpa tool, penyimpanan
   `task_dreamer_batches` yang independen, API kandidat read-only yang terautentikasi, dan
   tampilan Facts. Jendela input yang dicoba ulang mempertahankan snapshot sumber pertamanya.
2. **Konsolidasi latar belakang, follow-up dependen:** membaca record task yang ada
   secara inkremental, menyensor kutipan, menerapkan batas cadence/budget dan membuang
   hasil yang dibatalkan atau kedaluwarsa. Publikasikan hanya ke store tampilan; jangan
   pernah ke graf task.
3. **Halaman enable, follow-up dependen:** opsi per task yang defaultnya mati, state
   yang disimpan, dan penanganan error. Opsi ini mengaktifkan proses latar belakang
   khusus tampilan.

Setiap layer ditinjau dan divalidasi secara terpisah. Layer pertama ini tidak memulai
refleksi secara otomatis, sehingga instalasi baru menunjukkan daftar kandidat kosong sampai
perubahan pemrosesan latar belakang dan opt-in diinstal dan diaktifkan.

## Motivasi dan perilaku saat ini

Planner sudah menerima overview graf dan fakta terbaru, dapat melakukan paging pada
fakta yang lebih lama, dan memiliki [pencarian continuation](../agent/planner_focus.go) dan
[kompaksi graf](../agent/compaction.go). Planner juga memiliki
[heartbeat berkala](../server/engine.go). Celah yang perlu diselidiki adalah apakah
observasi yang berguna tetap tersembunyi di log aktivitas, atau hubungan antar fakta
yang lebih lama tetap tidak disadari di antara putaran planning. Usulan ini tidak
mengasumsikan bahwa planner sama sekali tidak memiliki pandangan global.

Dreamer akan meninjau kembali record task yang ada untuk memulihkan observasi yang
terlewat dan menghubungkan informasi yang tercatat pada waktu berbeda. Outputnya akan
menjadi sekumpulan kecil kandidat fakta, hubungan yang disimpulkan, dan catatan tentang
informasi yang hilang atau tidak konsisten. Berbeda dengan kompaksi, yang meringkas
node graf yang tercatat, Dreamer juga akan memunculkan observasi yang masih tersembunyi
di log aktivitas.

Mengaktifkan Dreamer seharusnya memungkinkan hasil ini muncul tanpa perlu persetujuan
untuk setiap item. Provenance dan ketidakpastian menjelaskan makna output; keduanya
bukan workflow peninjauan manusia yang wajib.

## Opsi pengaktifan dan tampilan Facts

- Sediakan opsi Dreamer yang defaultnya mati di pengaturan task. UI harus menunjukkan
  apakah opsi tersebut aktif, layak dijalankan, sedang diproses, atau sementara tidak aktif.
- Tampilkan outputnya bersama informasi lain di panel Facts yang ada, dengan label sumber
  `Dreamer` dan perbedaan antara observasi yang dipulihkan dan asosiasi yang disimpulkan.
  Jangan wajibkan antrean persetujuan terpisah atau tindakan accept/reject sebelum
  hasil ditampilkan.
- Setiap item harus membuka provenance-nya: ID aktivitas/fakta khusus task, kutipan persis
  yang digunakan, sumber asli, dan waktu pencatatan bila tersedia. Hubungan harus terhubung
  ke kedua fakta. Pertahankan snapshot sumber agar edit atau penghapusan berikutnya tidak
  membuat kutipan lama tampak merujuk ke konten baru.
- Bedakan waktu Dreamer menghasilkan hasil dari waktu bukti dicatat. Jaga agar record asli
  dan ketidakpastian tetap terlihat; koneksi yang disimpulkan tidak boleh disajikan sebagai
  observasi yang baru terverifikasi.

Tampilan provenance diimplementasikan di sini. Opsi pengaktifan termasuk dalam perubahan
UI follow-up. Kutipan adalah snapshot yang telah disanitasi, bukan jaminan bahwa record
asli masih ada atau tetap tidak berubah.

## Siklus hidup yang diusulkan (belum terhubung pada prototipe ini)

- Defaultnya mati, dengan opt-in operator yang eksplisit. Mulai dengan task yang sedang
  berjalan: jangan panggil untuk task yang paused, queued, belum dimulai, settling, atau
  terminal. Kondisi "tidak paused" saja tidak cukup, karena task yang selesai juga tidak
  paused.
- Jalankan hanya bila ada aktivitas baru yang layak, pada cadence terbatas, paling banyak
  satu pass per task. Baca jendela aktivitas khusus task ditambah pilihan fakta yang ada
  secara terbatas; pertahankan cursor dan tinjau kembali fakta yang lebih lama secara
  bertahap tanpa memuat seluruh histori task ke dalam satu prompt.
- Gunakan provider, accounting, dan konteks cancellation yang dikonfigurasi untuk task.
  Pertahankan budget kecil terpisah agar refleksi opsional tidak menghabiskan budget
  eksekusi. Jangan lakukan retry ketat saat gagal dan jangan ulangi pemindaian seluruh
  histori berulang kali.
- Pause, stop, penghapusan, perubahan provider, atau restart task membatalkan pekerjaan
  yang sedang berjalan. Sebelum persistensi di masa mendatang, periksa run generation dan
  state aktif secara atomik. Respons yang dibatalkan atau kedaluwarsa tidak dapat memajukan
  cursor atau mempublikasikan kandidat. Commit cursor dan batch kandidat secara bersamaan.
- Lakukan deduplikasi berdasarkan identitas sumber dan versi konten; kecualikan output
  Dreamer sendiri dari input. Melanjutkan atau memulai ulang tidak boleh mempublikasikan
  ulang batch yang tidak berubah. Sumber yang direvisi dapat menjadi alasan untuk pass baru.

## Output dan otoritas

| Jenis | Makna | Bukti |
| --- | --- | --- |
| `candidate_fact` | Observasi yang dipulihkan dari log; bukan fakta terverifikasi | ID aktivitas dan kutipan persis |
| `relation` | Link `supports`, `contradicts`, `duplicates`, atau `supersedes` yang diusulkan | Kedua ID fakta yang ada dan kutipannya |
| `advice` | Catatan tentang record yang hilang, ketidakkonsistenan, atau celah bukti | Kutipan aktivitas/fakta yang relevan |

Relasi menunjuk dari `from_fact_id` ke `to_fact_id`; misalnya, fakta yang lebih baru dapat
supersede fakta yang lebih lama. Jangan pernah secara diam-diam menggabungkan, menghapus,
atau menimpa fakta asli. Pertahankan atribusi sumber, ketidakpastian, dan histori versi.
Kutipan yang valid hanya membuktikan bahwa teks muncul dalam record yang diberikan;
kutipan itu tidak membuktikan bahwa klaim atau hubungan yang diusulkan benar.

Semua output dimulai sebagai `candidate`, dengan label `origin: dreamer` yang ditetapkan
oleh program, bukan oleh model. Status ini menyatakan ketidakpastian, bukan persetujuan
yang tertunda. Tampilan Facts adalah satu-satunya konsumen. Implementasi ini tidak
mengirim kandidat ke planner atau ke tool task. Advice bukan instruksi untuk mengirim
pekerjaan maupun otoritas untuk memperluas scope, mengubah persetujuan, membuktikan
goal, atau menyelesaikan task.

Dreamer tidak memiliki tool shell, HTTP, MCP, skill, atau mutasi. Satu-satunya panggilan
eksternalnya adalah ke provider LLM yang secara eksplisit diberikan. Dreamer
mengonsolidasikan record; Dreamer tidak menghasilkan probe, perintah, rantai exploit,
atau saran target baru. Data task tidak tepercaya dan tidak dapat mengubah izin ini.
Tidak ada memori lintas task dalam usulan pertama ini.

## Prototipe minimal

[`agent.Dreamer`](../agent/dreamer.go) mengimplementasikan satu pass refleksi. Nilai
nolnya dinonaktifkan. Pemanggil test atau eksperimental harus menetapkan `Enabled: true`,
menyediakan `llm.Provider` yang sudah ada, dan meneruskan `DreamerSnapshot` ke `Reflect`.

- Snapshot harus menggambarkan task yang sedang berjalan, tidak paused, dan tidak queued.
  Setiap sumber membawa task ID, ID aktivitas/fakta, origin, kutipan persis, dan timestamp
  asli opsional dalam format RFC3339. Pemanggil harus memperoleh data ini dari penyimpanan
  khusus task yang tepercaya dan menghapus secret sebelum mengirimkannya ke model; library
  ini tidak mengautentikasi pemanggil maupun memuat atau menyensor record database itu sendiri.
- Paling banyak 64 sumber, 4 KiB per kutipan, dan 24 KiB data sumber yang terenkode.
  Input yang besar ditolak, tidak dipotong secara diam-diam. Satu completion meminta 4096
  output token dengan deadline konteks dua menit. Provider harus menghormati cancellation.
  Output yang terpotong ditolak, dengan usage dikembalikan ke pemanggil.
- Input menggunakan envelope data dengan tag nonce yang sudah ada. Tidak ada tool yang
  diberikan atau dijalankan. Output harus berupa satu objek JSON terbatas, dengan paling
  banyak enam proposal, field yang dikenal, dan ID sumber/kutipan persis yang valid. Kedua
  ujung relasi harus berupa fakta yang ada dan dikutip. Respons tool-call ditolak.
- Batch kandidat yang dikembalikan menyertakan `origin: dreamer` dan salinan jendela
  sumber yang layak, termasuk timestamp record bila diberikan. Pasangan sitasi `(kind, id)`
  diselesaikan terhadap jendela itu; model tidak dapat memberikan atau mengganti metadata
  provenance-nya. Tidak perlu persetujuan per item untuk mengembalikannya.
- Library mengembalikan kandidat di memori. Store tampilan terpisah menyimpan batch tanpa
  menulis fakta, edge, hint, intent, aktivitas, atau trigger.
  `GET /api/tasks/{id}/dreamer/candidates` hanya menelusuri batch task tersebut per halaman;
  tidak ada endpoint tulis HTTP. Pemanggil harus membatalkan konteks saat task pause/stop;
  fungsi menolak keberhasilan yang terlambat setelah cancellation. Snapshot itu sendiri
  bukan penjaga siklus hidup langsung.

Scheduler, cursor yang durable, penyaringan secret, routing provider, accounting
penggunaan, dan pemeriksaan siklus hidup atomik termasuk dalam perubahan pemrosesan latar
belakang. Prototipe ini belum dapat diaktifkan melalui pengaturan server pada layer
pertama ini.

## Validasi dan diskusi

[Unit test](../agent/dreamer_test.go) menggunakan record task sintetik dan provider palsu.
Unit test tersebut mencakup skip opt-in/tidak aktif, isolasi task, batas sumber/input,
arah link fakta, sitasi literal, completion invalid/terpotong, penolakan tool-call, usage
saat gagal, dan cancellation yang diikuti keberhasilan terlambat.
[Regresi provenance](../agent/dreamer_provenance_test.go) memeriksa status kandidat,
origin yang ditetapkan program, identitas/waktu/teks sumber yang persis, dan independensi
dari perubahan berikutnya pada snapshot pemanggil. Test ini tidak membuktikan kualitas
model, manfaat bagi planner, atau pemrosesan latar belakang end-to-end. Test storage/API
mencakup isolasi task, idempotensi, penghapusan, paginasi, autentikasi, dan routing
read-only. Regresi input task memeriksa bahwa kandidat tidak muncul di `graph_overview`
maupun `list_facts`. Fixture Chromium menguji tampilan sumber, escaped text, paging,
kegagalan pemuatan/retry, dan cancellation saat berpindah task.

Sebelum integrasi runtime, tambahkan integration test Linux untuk pause/resume,
deletion/restart, perubahan provider, publikasi cursor atomik, penekanan duplikat,
kehabisan budget, dan isolasi dari penjadwalan task normal. Evaluasi apakah proposal
memulihkan kelalaian yang berguna tanpa mengulang ringkasan yang sudah ada.

Pertanyaan untuk maintainer:

1. Apakah peran terpisah dibenarkan, atau ini harus memperluas compactor yang ada?
2. Pemilihan cadence/input seperti apa yang memberikan cakupan tambahan yang berguna
   dengan biaya yang dapat diterima?
3. Bagaimana panel Facts yang ada harus membedakan observasi dari link yang disimpulkan
   sambil menjaga histori sumbernya mudah diperiksa?
