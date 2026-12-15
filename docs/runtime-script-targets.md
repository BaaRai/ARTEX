# Ekstraksi target script dalam mode Docker wajib

Handler Bash serta handler command/script kustom berjalan di balik proxy
wajib per task. Untuk task tanpa rule block global/task yang aktif dan tanpa
rule allow task yang aktif, string command Bash dan isi command/script yang
telah dirender tidak lagi ditafsirkan sebagai bukti adanya request jaringan.
Mencetak URL, heredoc, atau melakukan grep pada IP tidak lagi membuat
request persetujuan target pada titik pemindaian tersebut. Main sudah
menghindari DNS untuk nama yang belum disetujui setelah #993. Koneksi nyata
tetap memerlukan scope proxy.

Hal ini terpisah dari tool network_access di #815. Tool HTTP native, tool
remote yang tidak dikelola, dan eksekusi dengan sandbox nonaktif tetap
mempertahankan gate targetnya. Hanya penyiapan konteks sandbox tepercaya
yang dapat mengaktifkan optimasi ini; argumen JSON tidak dapat
melakukannya. Retest menggunakan scope conversation, bukan scope task, dan
tetap memakai pemindaian klasik: command lokal lolos, sedangkan target yang
dideklarasikan memerlukan persetujuan.

Preflight tool kustom tetap memindai parameter input. Hanya handler
command/script hasil rendernya yang dapat melewati pemindaian; handler HTTP
selalu menerapkan gate pada URL hasil render. Tidak ada snapshot
tool-kind/name yang disimpan pada awal intent, sehingga perubahan tool
kustom menjadi HTTP tidak dapat membuat preflight generiknya tetap terbebas
dari pemindaian.

Rule block dan rule allow task dibaca ulang sebelum setiap pemindaian yang
dilewati. Rule aktif apa pun memulihkan pemindaian yang ada untuk task
tersebut, termasuk block URL dan fuzzy-IP. Rule allow task dapat memberikan
izin egress proxy, tetapi tidak dapat memenuhi pin manusia pada target gate
atau menghapus audit trail-nya. Policy yang tidak dapat dibaca menolak
eksekusi. Fallback block yang konservatif tetap diperlukan sampai cakupan
deny runtime yang setara tersedia; rule URL/path tidak dapat begitu saja
diserahkan ke proxy CONNECT yang opaque. Tidak ada transport deny,
matcher, atau protokol proxy yang ditambahkan di sini.

Instalasi default tetap menggunakan pemindaian klasik: empat rule block
global bawaan yang aktif mencegah optimasi ini. Menonaktifkan perlindungan
untuk mengaktifkannya tidak disarankan; dukungan umum untuk default policy
memerlukan penanganan deny runtime (#821). PR ini hanya mencakup task yang
policy-nya memang sudah tidak memiliki rule semacam itu.

Pada jalur yang dilewati, tidak ada pin target per destination atau baris
target-decision. Scope task/company yang disetujui menjadi otorisasi
jaringan, ditegakkan oleh proxy wajib; koneksi di luar scope ditolak. Event
egress proxy dan riwayat tool bukan pengganti audit keputusan target gate.
Persetujuan runtime dan audit keputusan yang setara masih merupakan
pekerjaan lanjutan dan tidak dijamin oleh PR ini.
