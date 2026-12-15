# Metodologi attack surface eksternal black-box (pelajaran lapangan)

Pelajaran deterministik yang mensyaratkan bukti, disaring dari penilaian
eksternal black-box selama beberapa minggu pada estate teknologi carrier
yang terkelola (banyak zona, fleet cloud, API gateway, stack monitoring).
Seperti [rsi-lessons.md](rsi-lessons.md), setiap aturan di bawah ini
mencantumkan mekanisme yang menghasilkannya: setiap aturan lahir dari
false positive yang hampir dilaporkan, negatif yang hampir salah label,
atau temuan yang tidak dihasilkan scanner mana pun. Detail klien dihapus;
mekanismenya tidak.

Format: **isyarat → tindakan → alasan**, dikelompokkan menurut fase.

## 1. Ruang lingkup dan batasan

- **Isyarat: IP target apa pun sebelum paket apa pun dikirim.** Tindakan:
  tentukan kepemilikan dari `inetnum`/netname whois untuk IP persis itu,
  bukan dari catatan atau DNS. Alasan: catatan membawa CIDR yang lebih
  luas dari kenyataan (menyapu CIDR itu menempatkan trafik pada ruang
  pihak ketiga) dan record DNS yang basi menunjuk ke blok yang sudah
  tidak dimiliki target sejak bertahun-tahun lalu. Record yang basi itu
  sendiri adalah temuannya, termasuk hygiene kelas takeover, dan
  permintaannya adalah pensiun record, bukan pengujian service.
- **Isyarat: otorisasi scope agresif ("full swing").** Tindakan: anggap
  otorisasi itu hanya mencakup eksternal milik organisasi yang dinilai.
  Jaringan customer/tenant adalah pihak terpisah dengan izin tertulis
  terpisah. Intelijen pemilik yang menunjuk ke host sisi klien menetapkan
  prioritas; intelijen itu tidak pernah memberikan akses.
- **Isyarat: target milik mail/hosting farm bersama, CDN, atau ISP.**
  Tindakan: berhenti di batas dan buat observasi governance sebagai
  gantinya. Alasan: menyerang box provider untuk mencapai satu tenant
  merugikan pihak yang tidak terlibat.

## 2. Enumerasi didahulukan dibanding scanning

- **Isyarat: ASN dengan sedikit host terindeks.** Tindakan: enumerasikan
  estate dari `inetnum` RIPE/APNIC untuk IP aset yang diketahui; jangan
  percaya CIDR yang ditulis di ticket. Seluruh /24 milik sendiri dapat
  tersembunyi di ekor /22 yang salah dicatat.
- **Isyarat: pekerjaan CT-log.** Tindakan: query riwayat sertifikat untuk
  kata brand polos lintas TLD, bukan hanya domain yang diketahui; set
  nama sertifikat adalah daftar aset dan membuka seluruh zona yang belum
  terinventarisir (platform tenant carrier, antarmuka dev, edge
  pembayaran). Ketika agregator CT besar menjawab HTML untuk klien
  script (sering terjadi), beralih ke issuances API CertSpotter saja
  daripada men-debugnya.
- **Isyarat: host yang dicakup sertifikat wildcard.** Tindakan: ketahui
  bahwa CT log buta terhadap host tersebut, subdomain individual tidak
  pernah muncul sebagai issuance. Hanya sweep daftar kata DNS pada
  setiap varian zona yang menemukannya. "Tidak ada di CT" bukan berarti
  "tidak ada di sana".
- **Isyarat: setiap respons yang Anda ambil.** Tindakan: grep header (CSP
  `frame-ancestors`/`connect-src`, `Location`, body error) dan bundle JS
  untuk FQDN dan URL absolut, lalu resolve dan probe. Bundle memuat
  backend PaaS yang tidak dilacak inventaris mana pun; aplikasi HR
  korporat di atas PaaS hobi + CDN komoditas adalah pola nyata, dan
  temuannya adalah governance data, bukan exploitability.
- **Isyarat: indeks pasif (kelas InternetDB) menunjukkan port yang
  dicatat tertutup oleh scan aktif sebelumnya.** Tindakan: verifikasi
  ulang secara aktif sebelum menyatakan sensus ulang, riwayat indeks
  membuka kembali sensus yang "complete". Box yang didokumentasikan
  sebagai "ssh+dns only" ternyata membawa 9 service live, port database
  yang menghadap internet, dan webroot default OS termasuk di dalamnya.

## 3. Disiplin kegagalan scanner

- **Sweep kosong adalah kegagalan scanner sampai file outputnya
  membuktikan sebaliknya.** Scan SYN tanpa privilese mencetak "requires
  root" lalu berhenti, bila outputnya melewati grep ini tidak dapat
  dibedakan dari "nothing found". Ambil IP dari inventaris dengan regex,
  jangan pernah dengan `cut -f<field>` pada kolom yang ditebak.
  Verifikasi trailer penyelesaian sebelum memublikasikan negatif fleet
  apa pun.
- **`--open` menyembunyikan status filtered berdasarkan desain.**
  Sensus yang penting dijalankan sekali tanpa opsi itu untuk membedakan
  closed dari filtered.
- **Jangan pernah percaya nol hasil parse sendiri**: periksa silang
  jumlah hasil parse terhadap stdout scanner itu sendiri; regex port
  yang salah pernah membaca "0 open" pada run dengan 61 hit.

## 4. Atribusi lapisan dan kelas error

- **Bandingkan 404, bukan 200.** Beberapa kelas 404 *pada satu host*
  memperlihatkan stack proxy (front proxy dengan body plain 9-byte vs
  halaman aplikasi vs halaman default container). Atribusikan setiap
  halaman error ke lapisan yang menghasilkannya sebelum mempercayai apa
  pun tentang service di baliknya.
- **Halaman error memantulkan hal yang seharusnya tidak dipantulkan.**
  Halaman default container yang field detailnya memantulkan path
  request yang *telah ditulis ulang* mengungkap konteks deployment
  internal (nama konteks API yang tidak ada di inventaris mana pun) dari
  satu GET yang tidak terautentikasi. Tanyakan: apa yang dipantulkan
  halaman ini yang tidak ada di request?
- **Handler yang salah konfigurasi adalah oracle keberadaan file.**
  Ketika path menyajikan source mentah untuk file yang ada tetapi shell
  catch-all untuk semua hal lain, matriks status/content-type adalah
  directory listing. Jalankan baterai keberadaan kecil dengan mengikuti
  ketentuan handler.
- **Temuan bonus berasal dari noise salah konfigurasi**: header
  `Location` 301 yang membocorkan hostname k8s internal, halaman error
  yang memantulkan URL internal, host pre-prod yang menjawab tanpa DNS
  publik. Ajukan semuanya sebagai ticket sungguhan.

## 5. Monitoring dan dashboard adalah vault kredensial

- **Isyarat: host Grafana/Kibana atau sejenisnya.** Tindakan:
  `GET /login` dan baca JSON boot-config tanpa autentikasi. Grafana
  versi lama menserialisasikan seluruh konfigurasi datasource (kata
  sandi per-datasource plain text, connection string internal, username
  atas nama orang) ke halaman login.
- **Route proxy datasource meneruskan pemanggil yang tidak
  terautentikasi ke store pendukung.** Dashboard internet menjadi jalur
  baca internet menuju cluster analitik produksi yang menampung indeks
  billing harian. Disiplin pembuktian untuk store PII: health cluster +
  *nama indeks saja*, jangan pernah membaca dokumen, jangan pernah
  menulis, dan catat pengekangan itu di laporan.
- **Petunjuk halaman login atau pasangan hardcoded di bundle JS yang
  dikirim adalah temuan, terlepas dari apakah pasangan itu berfungsi
  atau tidak**. Pasangan seperti itu rutin dipakai ulang lintas
  environment. Ungkapkan; jangan jalankan (menjalankannya berarti
  mengakses sistem tanpa tindakan yang terdefinisi).

## 6. Fingerprint protokol sebagai pengganti banner versi

- **MySQL/MariaDB: sapaan yang dimulai dengan `0xFF` bukan sapaan.**
  Paket ERR sebelum username apa pun ada (host-gate 1130) berarti tabel
  grant adalah dindingnya, credential spray dari vantage itu mustahil
  secara struktural, dan versi server tidak pernah mencapai Anda. Teks
  error yang membawa hostname reverse-resolved milik Anda sendiri
  membuktikan server me-resolve setiap konektor: grant berbasis pola
  hostname kemudian hanya sekuat kontrol PTR. Laporkan port yang salah
  menurut policy + oracle gratis, bukan jalur auth.
- **Daemon SSH/FTP dengan banner yang di-scrub tetap dapat
  diidentifikasi umurnya dari suite algoritmenya**; node tersembunyi
  yang unik di estate dengan suite pra-2015 adalah ticket dengan
  sendirinya.
- **Port TCP yang menerima koneksi lalu tidak berbicara apa pun** adalah
  port-forward ke upstream yang mati atau service yang ter-allow-list,
  tidak dapat diatribusikan dari luar, tetap menjadi baris pemilik:
  listener publik anonim berusia dua bulan adalah tepat hal yang tidak
  ter-patch.
- **Pengungkapan source menaikkan kelas flaw desain secara gratis.**
  Shim PHP yang disajikan mentah mengungkap kontrak service dekripsi
  internal dan pola identity-by-header (`X-MSISDN` diterima sebagai
  identitas subscriber). Kebocoran dan desainnya adalah dua temuan;
  ajukan keduanya.

## 7. Baterai pengujian framing/desync

- **Buktikan dulu baseline sendiri.** Tembakkan request bersih identik
  sebanyak 3x; jika hasilnya bervariasi, verdict-nya adalah *pool config
  drift*, publikasikan itu sebagai temuan sendiri, dan tandai smuggling
  sebagai inconclusive, jangan pernah "negative".
- **Sinyal desync apa pun bersifat sementara sampai retest
  determinisme**: ulangan probe >=10 plus kontrol bersih >=5 dengan pola
  koneksi yang sama. Anomali canary yang kontrol bersihnya juga berbalik
  adalah drift pool LB, bukan parsing request. (Aturan ini menarik
  kembali satu klaim headline; temuan drift yang dihasilkannya tetap
  bertahan.)
- **Lapisan depan yang menolak ambiguitas dengan 400/422 adalah negatif
  berbentuk SAFE untuk bentuk itu**, catat apa yang TIDAK di-fuzz.
  Penolakan gateway ("no route") bukan verdict: tidak ada yang
  di-proxy.

## 8. Disiplin kredensial

- User targeted x pola yang disetujui pemilik saja; berhenti pada auth
  pertama dengan satu bukti read-only; catat "authorized by owner" di
  samping bukti.
- **Probe lockout sebelum baterai login apa pun**: daemon dapat
  melakukan blackhole handshake setelah N koneksi sementara tidak pernah
  mengunci akun, matriks cepat yang mati pada percobaan ke-N membuktikan
  adanya pertahanan, bukan kegagalan pengujian. Ukur window ban dan
  koreksi klaimnya.
- Error auth yang seragam dapat dipecahkan lewat crash differential
  (satu akun yang mengembalikan 500 memang ada), divalidasi dengan
  kontrol acak pada domain yang sama.

## 9. Kosakata verdict dan mekanisme kejujuran

- Hanya empat verdict: **PROVEN / PRESUMED / UNREACHABLE / NOT FOUND**.
  Jangan pernah menyimpulkan "tidak rentan" hanya dari ketiadaan sinyal;
  uji exploit bersih pada hal yang tidak dijaga adalah "tidak rentan
  *tetapi terbuka*" dan tetap tinggi karena dapat dieksploitasi tanpa
  exploit.
- **Koreksi headline dilakukan ke bawah saat retest determinisme
  gagal**, dan koreksi itu menyebar ke setiap artefak yang membawa klaim
  tersebut, register, one-pager, ringkasan. Perbaikan file di tempat
  hanya memperbaiki salinan lokal; sebutkan salinan yang beredar.
- **Pengekangan dicatat dan dikategorikan pada saat penulisan**:
  *impossible* (kontrol menahan, itu sendiri temuan) dibandingkan *held
  back* (proporsionalitas, scope). Catatan pengekangan yang mengaburkan
  keduanya terkesan sebagai klaim berlebihan atau terlalu hati-hati.
- **Manifest bukti dibangun ulang dengan overwrite, jangan pernah
  append**: manifest yang menggelembung karena append mengklaim lebih
  banyak file daripada yang ada dan memberikan atestasi yang kurang
  untuk file yang memang ada. Verifikasi berdasarkan integritas indeks
  file, bukan jumlah baris.
- Detector hit adalah hipotesis, jangan pernah temuan: triage daftar CVE
  scanner (noise atribusi versi), audit PoC yang diambil, dan jalankan
  kontrol negatif terhadap setiap oracle sebelum memercayai hasil
  positif.

## 10. Estate berubah di tengah window penilaian

- **Jalankan ulang probe konfigurasi sebelum publikasi**: estate
  memperbaiki hal-hal selama window audit, dan perubahan lintas platform
  terkoordinasi yang mendarat dalam <24h adalah bukti itu sendiri
  (organisasi *bisa* mendorong perubahan secara terpusat; hal itu
  mempertajam setiap ticket upgrade yang tersisa).
- **State baru selama window adalah fakta timeline**: IP yang tidak
  aktif mulai melayani di tengah window, edge yang bermigrasi ke cloud
  baru selagi tidak ada di inventaris pemilik (divergensi CMDB adalah
  temuan sendiri), halaman dengan hash berubah yang membuktikan hal itu
  terawat.
- Permintaan penutupan menyebutkan artefak internal minimum yang akan
  mensertifikasi apa yang tidak dapat disertifikasi pengujian eksternal:
  satu perintah versi, satu tabel rute, satu window log, bukan "tolong
  audit".
