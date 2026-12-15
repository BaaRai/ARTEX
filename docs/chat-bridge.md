# Bot chat (Inbound Chat Bridge)

Bot chat memungkinkan operator berbicara dengan ARTEX dari aplikasi chat, bukan dari UI web. Telegram adalah
transport pertama. Halaman ini membahas cara menghubungkan bot, siapa yang boleh menggunakannya, perintah task, percakapan
main agent, dan persetujuan jarak jauh
([isu #5](https://github.com/BaaRai/ARTEX/issues/5)).

Notifikasi keluar (mengirim temuan ke chat) adalah fitur terpisah di
**System → Notifications** dan tetap berfungsi tanpa bot.

---

## Pengaturan

1. Buat bot dengan [@BotFather](https://t.me/BotFather) dan salin tokennya. Beri ARTEX bot sendiri:
   Telegram mengizinkan satu consumer per token, jadi token yang sudah dipakai poller lain atau oleh
   webhook akan gagal dengan error konflik.
2. Buka **System → Chat bot**, tempel tokennya, nyalakan bot, lalu simpan. **Test connection** menanyakan
   Telegram bot mana yang dimiliki token tersebut; tidak mengirim pesan apa pun. Kartu status menampilkan **Online**
   dan username bot setelah bot mulai polling.
3. Selama allowlist masih kosong, bot tidak melayani chat apa pun. Dari setiap chat yang ingin digunakan (chat pribadi
   atau grup), kirim pesan apa pun ke bot: bot akan membalas sekali dengan penolakan yang menyebutkan ID chat.
4. Tambahkan ID chat tersebut ke **Allowed chat IDs** lalu simpan. Perubahan langsung berlaku.
5. Untuk grup, tambahkan juga ID pengguna setiap orang yang boleh memberi perintah ke bot ke **Allowed user
   IDs**. Anggota yang tidak terdaftar menerima penolakan yang menyebutkan ID penggunanya. Daftar ini milik
   bot, bukan milik satu grup: pengguna yang terdaftar dapat menggunakan bot di semua grup yang diizinkan.
6. Kirim `/help` untuk melihat perintahnya. `/whoami` menampilkan ID chat dan ID pengguna Anda.
7. Kirim `/tasks`, lalu `/task <id>` untuk memilih task yang dikerjakan chat ini.

## Perintah

| Perintah | Fungsinya |
| --- | --- |
| `/tasks` | Sepuluh task terbaru (yang disematkan lebih dulu) beserta status dan jumlah temuan |
| `/task <id>` | Memilih task yang dikerjakan chat ini. Tanpa id, menampilkan task yang dipilih |
| `/pause [id]` | Menjeda task, seperti tombol pause di UI web |
| `/resume [id]` | Memulai ulang task. Task dapat masuk antrean jika batas konkurensi tercapai |
| `/findings [id]` | Jumlah temuan dan sepuluh temuan paling parah: judul, tingkat keparahan, dan status |
| `/whoami` | ID chat dan ID pengguna Anda |
| `/help` | Daftar perintah |

`[id]` defaultnya adalah task yang dipilih. Setiap chat menyimpan pilihannya sendiri di database, jadi
pilihan tetap ada setelah restart dan dua chat dapat mengerjakan task berbeda. Pilihan ini hanya kemudahan,
bukan batasan: seperti administrator di UI web, pengguna yang diizinkan dapat menyebutkan task apa pun, misalnya
`/pause 12`.

Pesan apa pun yang bukan perintah diteruskan ke **main agent** dari task yang dipilih. Ini adalah
percakapan yang sama dengan web chat task tersebut: pesan muncul di sana, agent bekerja seperti untuk pesan
web, dan ketika turn selesai, chat diberi tahu bahwa agent telah menjawab, disertai tautan (lihat
**Text excerpts** di bawah untuk cara meneruskan jawabannya sendiri). Selama agent masih
menjawab, pesan baru ditolak; kirim lagi setelah jawaban tiba. Menjeda task menghentikan turn
yang sedang berjalan, dan chat diberi tahu soal itu.

Balasan menautkan kembali ke ARTEX ketika **Link-back URL** diatur di **System → Notifications**.

## Persetujuan

Ketika aturan intersep atau target gate meminta keputusan manusia pada sebuah task, permintaan tersebut
dikirim ke setiap chat yang memilih task tersebut dengan `/task`, disertai tombol **Allow** dan **Block**. Satu
kali tekan memutuskan permintaan itu persis seperti tombol di ARTEX, dan catatan persetujuan mencantumkan
pengguna chat sebagai approver (`telegram:<user id>`). Pesan kemudian diedit untuk menampilkan hasil dan
tombolnya dihapus.

- Pesan menampilkan task, tool, agent, alamat target untuk permintaan target, dan
  skor risiko. Permintaan itu sendiri dan alasan aturan bersifat teks bebas, jadi hanya ditampilkan
  bila **Send text excerpts** aktif, dan itu pun difilter.
- Tombol hanya berfungsi satu kali, hanya di chat dan pada pesan tempat tombol tersebut dikirim, dan kedaluwarsa setelah
  30 menit. Jika permintaan diputuskan lebih dulu di ARTEX atau di tempat lain, atau tombol kedaluwarsa,
  pesan diedit dan tombolnya dihapus. Setelah itu, putuskan di ARTEX.
- Dalam grup, hanya pengguna yang diizinkan yang dapat menekan tombol; siapa pun selain itu menerima pemberitahuan berisi ID penggunanya. Grup
  tanpa pengguna yang diizinkan tidak menerima permintaan persetujuan.
- Permintaan dicari setiap beberapa detik selama bot aktif.

### Kutipan teks

**Send text excerpts** nonaktif secara default. Saat nonaktif, semua yang dikirim bot memakai redaksi tetap, judul,
status, jumlah, dan tautan: jawaban main agent diumumkan dengan tautan, dan task tanpa nama
dicantumkan sebagai `(unnamed)` alih-alih deskripsinya. Saat aktif, bot juga meneruskan jawaban tersebut dan menampilkan
deskripsi task tanpa nama, difilter seperti dijelaskan di bawah. Aktifkan hanya jika chat boleh
menerima apa yang ditulis agent tentang target.

## Model keamanan

- **Hanya chat yang masuk allowlist yang dilayani.** Chat yang tidak terdaftar menerima satu baris penolakan yang menyebutkan ID
  chatnya, lalu diabaikan. Bot mengingat hingga 1024 chat yang ditolak, lintas penyimpanan bot yang sama;
  setelah melewati batas itu bot mulai dari awal lagi, jadi sebuah chat dapat ditolak satu kali lagi tetapi chat baru selalu
  diberi tahu ID-nya. Allowlist kosong tidak melayani chat apa pun; itulah keadaan awal bot baru selama Anda
  mengumpulkan ID chat.
- **Dalam grup, hanya pengguna yang diizinkan yang memberi perintah.** Pengirim juga harus ada di **Allowed user
  IDs**, dan grup tanpa pengguna yang diizinkan tidak melayani siapa pun. Anggota yang tidak terdaftar menerima satu penolakan
  yang menyebutkan ID penggunanya. Chat pribadi adalah penggunanya sendiri dan tidak memerlukan entri.
- **Grup yang diizinkan adalah audiens bersama.** Daftar pengguna menentukan siapa yang dapat memberi perintah, bukan siapa
  yang dapat membaca balasan. Setiap anggota grup yang diizinkan melihat semua yang dikirim bot di sana (daftar
  task, temuan, permintaan persetujuan), termasuk anggota yang ditambahkan kemudian dan, tergantung
  pengaturan riwayat grup, pesan sebelumnya juga. Izinkan grup hanya jika setiap anggota boleh melihat hal itu.
- **Secara default hanya ringkasan dan tautan.** Balasan membawa judul task dan temuan, status, dan
  jumlah, tidak pernah bukti temuan atau ringkasannya. Teks bebas hanya keluar bila **Send text
  excerpts** aktif, dan itu pun melalui filter: kode dihapus (blok fenced dan indented, di tempat agent
  menaruh permintaan, respons, dan output tool), kredensial task yang tersimpan dimasking, dan begitu juga
  bentuk secret yang umum (kredensial dalam URL, header authorization dan cookie, token bearer, JWT,
  format API key yang dikenal luas, `curl -u`, cookie sesi, dan pasangan gaya `password=…`, termasuk
  nilai yang dikutip). Teks dipotong hingga 1500 karakter, dan jawaban lengkap tetap ada di ARTEX. Filter tidak dapat
  mengetahui setiap bentuk kredensial, karena itu kutipan bersifat opt-in.
- **Tombol persetujuan satu kali pakai.** Setiap pesan persetujuan membawa nonce acak dalam data tombolnya.
  Hanya SHA-256 dari nonce yang disimpan, jadi membaca database tidak memberikan tombol yang berfungsi.
  Penekanan diperiksa terhadap chat, pesan, kedaluwarsa, dan apakah nonce sudah dipakai, dan
  nonce habis dipakai dalam pernyataan database yang sama, jadi penekanan yang diputar ulang atau diteruskan, penekanan
  kedua, atau penekanan yang bersamaan dengan keputusan di ARTEX tidak dapat bertindak dua kali. Penekanan melewati aturan akses yang
  sama seperti pesan.
- **Jawaban yang terlambat diperiksa ulang.** Jawaban dibuang bila, saat agent bekerja, bridge
  dimatikan, chat dihapus dari allowlist atau, dalam grup, pengguna yang bertanya
  dihapus dari daftar pengguna.
- **Tidak ada port masuk.** Bot menggunakan long polling (`getUpdates`) melalui HTTPS keluar.
- **Token adalah secret.** Token dienkripsi saat disimpan dengan `keys/secret.key` seperti secret tersimpan
  lainnya, ditampilkan dalam bentuk masked di UI dan API, dan tidak pernah ditulis ke log atau pesan error (error hanya menyimpan
  skema dan host dari alamat API). Mengubah alamat API mengharuskan memasukkan token lagi,
  jadi token tersimpan tidak pernah dikirim ke host baru. Alamat API harus menggunakan `https`:
  token berada dalam path URL, dan balasan adalah update yang ditindaklanjuti bot. `http`
  polos hanya diterima dengan `ARTEX_NOTIFY_ALLOW_LOCAL=1`, untuk server uji lokal.
- **Pengaman jaringan yang sama seperti notifikasi.** Panggilan menolak alamat loopback dan link-local (termasuk
  metadata cloud) kecuali `ARTEX_NOTIFY_ALLOW_LOCAL=1`, dan tidak pernah mengikuti redirect lintas host.
- **Tidak ada replay.** Kursor update di-commit sebelum batch ditindaklanjuti, jadi
  crash menghilangkan satu batch alih-alih menjalankannya dua kali. Pesan yang berusia lebih dari dua menit saat mencapai ARTEX (misalnya
  backlog yang mengantre saat ARTEX down) dibuang dan dicatat, bukan dijalankan.
- **Teks pesan tidak dicatat.** Log (tag `[tgbot]`) mencatat chat, pengirim, dan keputusan,
  serta pengguna mana yang menjeda, melanjutkan, atau mengirim pesan ke task mana.

## Perubahan konfigurasi

Menyimpan formulir langsung berlaku, tanpa restart: polling yang sedang berjalan disela dan
konfigurasi baru dibaca. Token baru menghapus kursor update, karena ID update Telegram
berlaku per bot. Batch yang diambil berdasarkan konfigurasi yang diganti selama polling dibuang.

## API

Semua route memerlukan JWT administrator.

| Metode | Jalur | Tujuan |
| --- | --- | --- |
| `GET` | `/api/chat-bridges` | Setiap transport beserta konfigurasi masked, allowlist, dan status langsungnya |
| `PUT` | `/api/chat-bridges/{kind}` | Menyimpan `enabled`, `config`, `allowed_chats`, `allowed_users`, dan `share_text`; field yang dihilangkan tetap memakai nilai tersimpan |
| `POST` | `/api/chat-bridges/{kind}/test` | Memeriksa token tersimpan dan mengembalikan identitas bot |

`config` mengikuti konvensi channel notifikasi: nilai masked yang dikirim balik tanpa perubahan mempertahankan
secret tersimpan, dan string kosong menghapus sebuah field. Field Telegram adalah `bot_token` dan
`base_url` opsional (alamat `https` dari server Bot API self-hosted). `status.state` langsung
adalah `off`, `connecting`, `online`, atau `error`, dengan `last_error` saat gagal.
