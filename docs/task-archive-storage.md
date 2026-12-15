# Penyimpanan arsip task

Arsip task secara default menggunakan disk lokal. Backend opsional yang kompatibel
dengan S3 memindahkan paket task dingin ke object storage sambil mempertahankan
Archive, Restore, dan Delete. Workspace aktif dan PostgreSQL tetap lokal. Ini adalah
penyimpanan dingin task, bukan cadangan instalasi lengkap; rencana pemulihan harus
menjaga database, direktori data, objek bucket, dan kredensial atau role yang
diperlukan untuk membacanya.

## Konfigurasi

Gunakan bucket privat dan prefix terpisah untuk setiap instalasi ARTEX. Atur
enkripsi default bucket agar sesuai dengan mode yang dipilih di bawah ini, dan
terapkan mode/key tersebut melalui bucket policy. ARTEX tidak menyediakan atau
memeriksa pengaturan enkripsi bucket.

Atur environment server berikut dan mulai ulang ARTEX:

```dotenv
ARTEX_ARCHIVE_STORAGE=s3
ARTEX_ARCHIVE_S3_ENDPOINT=https://s3.us-east-1.amazonaws.com
ARTEX_ARCHIVE_S3_REGION=us-east-1
ARTEX_ARCHIVE_S3_BUCKET=your-artex-archives
ARTEX_ARCHIVE_S3_PREFIX=artex/tasks
ARTEX_ARCHIVE_S3_SSE=AES256
```

Dengan EC2 instance role, ECS task role, atau sumber kredensial lain yang didukung
SDK, access key khusus arsip tidak diperlukan.

| Variabel | Arti |
| --- | --- |
| `ARTEX_ARCHIVE_STORAGE` | `local` (default) atau `s3`. |
| `ARTEX_ARCHIVE_S3_ENDPOINT` | Origin HTTPS yang wajib, tanpa bucket/path/query. HTTP loopback diizinkan untuk pengujian lokal. |
| `ARTEX_ARCHIVE_S3_REGION` | Region penandatanganan; defaultnya `us-east-1`. |
| `ARTEX_ARCHIVE_S3_BUCKET` | Nama bucket yang wajib. |
| `ARTEX_ARCHIVE_S3_PREFIX` | Prefix objek; defaultnya `artex/tasks`. |
| `ARTEX_ARCHIVE_S3_SSE` | `AES256` (default, SSE-S3) atau `aws:kms` (SSE-KMS). Tidak ada mode tanpa enkripsi. |
| `ARTEX_ARCHIVE_S3_KMS_KEY_ID` | ARN key KMS lengkap opsional (bukan alias atau ID key mentah); hanya valid dengan `aws:kms`. Kosongkan untuk menggunakan key KMS terkelola dari provider. |
| `ARTEX_ARCHIVE_S3_ACCESS_KEY_ID` | Override kredensial khusus opsional; harus disertai secret key. |
| `ARTEX_ARCHIVE_S3_SECRET_ACCESS_KEY` | Secret untuk override khusus tersebut. |
| `ARTEX_ARCHIVE_S3_SESSION_TOKEN` | Token sesi opsional untuk kredensial sementara khusus. |
| `ARTEX_ARCHIVE_S3_PATH_STYLE` | `true` untuk server path-style; jika tidak, digunakan addressing virtual-hosted. |

Mode yang tidak valid atau override kredensial parsial menyebabkan konfigurasi
gagal, bukan diam-diam beralih ke penyimpanan lokal atau kredensial ambient.
Pertahankan bucket, endpoint, prefix, dan akses baca/hapus selama arsip jarak jauh
masih ada. Arsip lokal lama tetap dapat digunakan; arsip tersebut tidak diunggah
secara otomatis.

## Enkripsi dan izin

Setiap unggahan objek tunggal dan inisiasi multipart secara eksplisit meminta
enkripsi sisi server yang dikonfigurasi. Verifikasi unggahan juga mewajibkan HEAD
melaporkan mode yang diminta dan identifier key KMS yang tidak kosong untuk
SSE-KMS. Ketika ARN key dikonfigurasi, HEAD harus mengembalikan ARN yang persis
sama sebelum ARTEX menerima objek. Pemeriksaan ukuran dan readback SHA-256 lengkap
tetap wajib; metadata enkripsi tidak menggantikan verifikasi konten.

Untuk SSE-KMS, atur enkripsi default bucket dan ARTEX ke `aws:kms`; atur
`ARTEX_ARCHIVE_S3_KMS_KEY_ID` ke key yang dimaksudkan ketika menggunakan key yang
dikelola pelanggan. Permintaan `AES256` yang eksplisit lebih diutamakan daripada
default KMS bucket, jadi jangan biarkan ARTEX pada SSE-S3 ketika bucket
dimaksudkan menggunakan KMS.

Principal memerlukan izin unggah objek, baca (HEAD dan ranged GET), hapus, dan
multipart upload/abort. Untuk bucket berversi, berikan juga
`s3:DeleteObjectVersion`: verifikasi yang gagal akan menghapus versi yang baru
diunggah, bukan membuat delete marker. Unggahan/readback KMS juga memerlukan izin
key-policy dan IAM yang berlaku untuk `kms:GenerateDataKey` dan `kms:Decrypt`.
Pertahankan key KMS lama dan izin decrypt ketika mengganti key atau mode; restore
tidak mewajibkan objek lama menggunakan kebijakan unggahan saat ini.

Provider yang kompatibel harus mendukung mode SSE yang diminta dan metadata
HEAD-nya, plus pembacaan ranged bersyarat. Provider yang mengabaikan permintaan
enkripsi atau tidak dapat mengonfirmasinya akan ditolak; task asli dipertahankan.
File sumber lokal dan file sementara mempertahankan perlindungan disk lokal dan mode
terbatas yang sudah ada.

Lihat [kontrak enkripsi dan izin PutObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html)
dan [aturan respons enkripsi HEAD](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html).

## Sumber kredensial

Tanpa override khusus arsip, ARTEX menggunakan rantai kredensial default AWS SDK,
termasuk variabel environment AWS standar, profil bersama, web identity, kredensial
task ECS, dan kredensial instance EC2 melalui IMDS. Kredensial role mempertahankan
perilaku refresh otomatis dari SDK. Profil bersama bernama dapat dipilih dengan
`AWS_PROFILE`.

Untuk provider eksternal yang kompatibel dengan S3, key khusus dapat diberikan
melalui variabel khusus arsip. Kedua bidang key wajib ada; token sesi didukung
untuk kredensial sementara. Override eksplisit ini lebih diutamakan daripada
kredensial AWS ambient. Kredensial sementara yang diberikan operator harus
dirotasi oleh operator; kredensial tersebut bukan provider role IAM.

Saat startup server, klien arsip menangkap konfigurasi kredensialnya sebelum ARTEX
menghapus key khusus arsip dan variabel kredensial AWS ambient yang didukung dari
environment proses. Shell agen, tools, dan server MCP stdio oleh karena itu tidak
mewarisi nilai tersebut. Provider role mempertahankan konfigurasi yang diperlukan
untuk refresh. Pembersihan environment ini tidak membatasi akses ke file
kredensial bersama, file token, atau metadata instance; akses tersebut memerlukan
kontrol akses tersendiri.

Kedua mode kredensial memuat konfigurasi AWS bersama, termasuk `AWS_CA_BUNDLE`
untuk certificate authority privat. Redirect HTTP ditolak untuk semua permintaan
arsip, termasuk 307/308; konfigurasikan endpoint akhir secara langsung.

Simpan secret di file environment layanan yang terlindungi di luar repository dan
frontend. `EnvironmentFile=` systemd dapat menunjuk ke file mode-0600 milik root.
Lihat [dokumentasi rantai kredensial AWS SDK](https://docs.aws.amazon.com/sdk-for-go/v2/developer-guide/configure-gosdk.html).

## Siklus hidup

1. Jeda atau selesaikan task, lalu gunakan aksi **Archive**.
2. ARTEX melakukan staging pada file sumber dan membangun paket `.tar.zst` lokal.
   Paket besar menggunakan unggahan multipart, awalnya bagian 8 MiB dengan dua
   upload workers; SDK meningkatkan ukuran bagian untuk file seekable yang sangat
   besar.
3. ARTEX mengonfirmasi metadata enkripsi dan membaca kembali seluruh objek,
   dengan memeriksa ukuran dan SHA-256. ETag dan metadata checksum unggahan saja
   tidak cukup.
4. **Hanya setelah verifikasi dan commit PostgreSQL yang berhasil** ARTEX
   menghapus paket lokal dan file sumber yang di-stage. Lokasi arsip yang telah
   di-commit adalah URI `s3://`; tidak ada migrasi skema atau format arsip.
5. **Restore** mengunduh dan memverifikasi sebelum memasang file dan baris
   database. Paket jarak jauh hanya dikonsumsi setelah restore berhasil
   di-commit.
6. **Delete** melakukan commit penghapusan stub arsip, lalu membersihkan objek.
   Jurnal yang persisten mempertahankan pekerjaan pembersihan yang gagal.

Daftar arsip mengidentifikasi **Object storage** atau **Local storage** hanya
setelah lokasi penyimpanan ada; arsip yang masih dalam antrean/diunggah tidak
secara default diberi label lokal. Fase verifikasi unggah/unduh tetap terlihat.
Pembacaan menggunakan rentang 8 MiB terbatas yang dipatok ke ETag objek. Setiap
rentang memiliki maksimal lima percobaan HTTP total, termasuk error layanan
sementara dan body yang terputus; retry SDK dinonaktifkan di dalam loop tersebut.
Setiap percobaan memiliki batas dua menit dan pembatalan akan menyela permintaan
maupun jeda retry.

## Pemulihan setelah interupsi

Jurnal staging sumber dan jurnal restore berada bersama arsip task. Jurnal
pembersihan jarak jauh berada di bawah `data/archives/tasks/.remote`; jurnal
tersebut berisi lokasi, bukan kredensial. Simpan direktori ini bersama PostgreSQL
dan data instalasi.

| Interupsi | Pemulihan |
| --- | --- |
| Selama staging/kompresi, sebelum jurnal unggahan ada | Rollback file sumber yang di-stage. Hapus paket sementara apa pun, termasuk file `.partial` yang ditulis sebagian, hanya setelah rollback berhasil. Pertahankan jurnal staging jika pembersihan gagal agar pemulihan dapat mencoba lagi. Task tetap berada di PostgreSQL. |
| Setelah jurnal unggahan, sebelum verifikasi berhasil | Lakukan rollback file sumber dan bersihkan objek/paket yang belum di-commit. Pembersihan yang gagal mempertahankan jurnalnya untuk dicoba lagi. |
| Setelah verifikasi, sebelum commit database | Perlakukan objek sebagai belum di-commit: pertahankan task asli dan bersihkan objek orphan tersebut. Verifikasi saja tidak pernah mengizinkan penghapusan lokal. |
| Setelah commit database, sebelum pembersihan paket/staging | Pertahankan objek yang telah di-commit dan selesaikan pembersihan lokal. Lokasi dan checksum yang persisten menetapkan commit, meskipun Restore atau Delete telah diantrekan sejak saat itu. |
| Unduhan/ekstraksi sebelum file hasil restore dipasang | Hapus data ekstraksi sementara; pertahankan objek jarak jauh dan stub arsip untuk percobaan lain. |
| File hasil restore telah dipasang, sebelum restore database di-commit | Lakukan rollback file yang terpasang menggunakan jurnal restore. Pertahankan paket jarak jauh. |
| Restore database telah di-commit, sebelum pembersihan jarak jauh | Kenali task yang sudah di-restore dan selesaikan pembersihan tanpa memutar ulang baris database. |
| Objek telah dikonsumsi, sebelum stub arsip hasil restore dihapus | Lewati unduhan/replay; ulangi penghapusan objek yang idempoten dan hapus stub tersebut. |
| Jurnal Delete telah ditulis, sebelum penghapusan database di-commit | Pertahankan objek selama stub arsipnya masih ada. Operasi Delete yang diantrekan dapat mencoba lagi. |
| Penghapusan database telah di-commit, sebelum penghapusan objek berhasil | Outbox yang persisten mempertahankan URI dan mencoba lagi penghapusan objek. |
| Unggahan gagal lama tetap ada setelah percobaan ulang menggunakan penyimpanan lokal | Hapus objek jarak jauh yang ditinggalkan, tetapi pertahankan paket lokal yang direferensikan oleh baris arsip yang telah di-commit. |

Aturan pemulihan staging juga berlaku untuk arsip lokal. Pengujian khusus mencakup
kedua mode penyimpanan dengan status ready, restore-queued, delete-queued, dan
uncommitted. Pengujian PostgreSQL/HTTP-S3 tambahan merekonstruksi operasi yang
terputus pada 14 batas persisten dan mengulangi pemulihan untuk memeriksa
idempotensi.

Kegagalan unggahan multipart yang ditangani, termasuk pembatalan, memicu abort
dengan konteks pembersihan terpisah selama 30 detik. Verifikasi enkripsi/konten
yang gagal juga menghapus objek yang baru diunggah (versi persisnya bila tersedia)
sambil mempertahankan sumber. Kegagalan pembersihan dikembalikan bersama error
asli. Kematian proses yang tiba-tiba masih dapat meninggalkan unggahan multipart
yang belum selesai atau versi objek; konfigurasikan kedaluwarsa lifecycle bucket
untuk unggahan tidak lengkap dan kebijakan retensi versi. Jurnal pemulihan
berbasis URI tidak mempertahankan ID versi, jadi kebijakan lifecycle tetap
diperlukan setelah crash atau pembersihan versi yang gagal.

## Kebutuhan disk dan transfer

Pembuatan arsip tetap memerlukan ruang lokal sementara untuk paket terkompresi.
Restore memerlukan ruang untuk unduhan dan file hasil ekstraksi. Readback unggahan
penuh dan restore menimbulkan pembacaan penyimpanan dan biaya transfer yang
berlaku. Pembersihan jarak jauh yang gagal tidak mencegah pemrosesan job arsip
lokal lain yang tidak terkait setelah permintaan pembersihan yang gagal
dikembalikan.

## Pemeriksaan konektivitas opsional

Jalankan `go run ./cmd/artex-archive-check` dengan environment arsip untuk
mengunggah, memverifikasi, mengunduh, dan menghapus objek unik kecil. Perintah ini
melakukan operasi bucket nyata tetapi tidak menyentuh data task, dan melaporkan
kegagalan pembersihan.

Pengujian otomatis menggunakan fixture HTTP untuk S3 dan kredensial metadata, plus
PostgreSQL terisolasi. Pengujian tersebut tidak menetapkan kompatibilitas dengan
bucket cloud langsung.
