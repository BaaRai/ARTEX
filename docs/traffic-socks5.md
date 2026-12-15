# Proksi inbound SOCKS5 opt-in & perekaman TCP mentah (P4.1a)

ARTEX menyediakan listener inbound **RFC 1928 SOCKS5 `CONNECT`** opt-in di `traffic/` yang mencatat koneksi TCP mentah secara terpisah dari traffic HTTP.

## Konfigurasi opt-in (nonaktif secara default)

| Variabel lingkungan | Default | Perilaku |
|---|---|---|
| `ARTEX_SOCKS5_ENABLED` | tidak diatur (nonaktif) | Atur ke `1` / `true` / `on` / `yes` untuk menjalankan listener SOCKS5 di `127.0.0.1:1080` (loopback). Nilai eksplisit `0` / `false` / `off` / `no` memaksanya nonaktif meskipun `ARTEX_SOCKS5_ADDR` diatur. |
| `ARTEX_SOCKS5_ADDR` | `127.0.0.1:1080` | Alamat bind TCP eksplisit; nilai non-kosong juga mengaktifkan listener kecuali `ARTEX_SOCKS5_ENABLED` secara eksplisit bernilai false. |

- **Flag nonaktif**: tidak ada listener SOCKS5 yang dijalankan dan proksi perekaman HTTP MITM tetap sama persis per byte.
- **Memerlukan traffic recorder**: server hanya menjalankan listener SOCKS5 jika traffic recorder diaktifkan (di dalam blok proksi traffic di `server/manager.go`). Jika penangkapan traffic dinonaktifkan, pengaturan `ARTEX_SOCKS5_ENABLED` / `ARTEX_SOCKS5_ADDR` tidak membuka listener.
- **Agent tidak berubah**: worker dan tool tetap menunjuk `HTTP_PROXY`, `HTTPS_PROXY`, dan `ALL_PROXY` ke proksi HTTP yang sudah ada; ARTEX tidak mengalihkan agent ke SOCKS5 secara diam-diam.
- **Hanya klien loopback**: RFC 1929 username/password (`0x02`) tidak memverifikasi kredensial (username hanya membawa penanda pace `artex-pace`), sehingga metode ini ditawarkan dengan ketentuan yang sama seperti tanpa autentikasi (`0x00`): hanya untuk klien loopback. Klien yang terhubung dari alamat lain ditolak dengan `0xFF` (*tidak ada metode yang dapat diterima*) apa pun metode yang ditawarkannya, sehingga pengikatan `ARTEX_SOCKS5_ADDR` ke alamat non-loopback tidak membuka proksi terbuka; konfigurasi itu hanya tidak menerima klien remote. Target gate dan egress governor tetap berlaku untuk setiap koneksi yang diterima.

## Cakupan protokol (P4.1a)

- **Perintah**: `CONNECT` (`0x01`) secara default. `BIND` (`0x02`) dan perintah yang tidak dikenal mengembalikan balasan RFC 1928 `0x07` (*Perintah tidak didukung*). `UDP ASSOCIATE` (`0x03`) juga mengembalikan `0x07` kecuali `ARTEX_SOCKS5_UDP_ENABLED=1` diatur (lihat [docs/traffic-socks5-udp.md](traffic-socks5-udp.md)).
- **Pengalamatan**: IPv4 (`0x01`), nama domain (`0x03`), dan IPv6 (`0x04`). Tipe alamat yang tidak dikenal mengembalikan `0x08` (*Tipe alamat tidak didukung*).
- **Autentikasi**:
  - Peer loopback (`net.IP.IsLoopback()`) dapat terhubung dengan **No Auth** (`0x00`). Peer non-loopback yang hanya menawarkan `0x00` ditolak dengan `0x05 0xFF`.
  - **Username/Password** (`0x02`, RFC 1929) diterima tanpa memerlukan kredensial agar klien dapat mengirim penanda pace (`artex-pace`, `egress.PaceUser`) melalui username.
- **Relay**: full-duplex, menangani half-close (`CloseWrite` saat EOF pada setiap arah).

## Penegakan kebijakan sebelum dialing

Sebelum membuka soket TCP keluar apa pun, listener memanggil kontrol yang sama dengan yang digunakan jalur HTTP:

1. **Egress governor (`egress.Do(egress.Current(), ...)` )**: menegakkan profil noise yang aktif (`off` adalah passthrough tanpa penundaan). Jika waktu tunggu untuk slot/token melampaui `PaceTimeout`, koneksi ditolak sebelum dialing dengan balasan SOCKS5 `0x02` (*Koneksi tidak diizinkan oleh ruleset*).
2. **Target gate (`intercept.Interceptor.DialSOCKS5` / `intercept.PinnedDialer`)**: menegakkan aturan blokir aset global (sebelum dan sesudah resolusi DNS terbaru) dan pin/pengecualian `intercept.TargetScope` yang diaktifkan, serta hanya melakukan dial ke alamat yang terverifikasi. Target yang diblokir mengembalikan `0x02` sebelum dialing; kegagalan pencarian DNS mengembalikan `0x04` (*Host tidak dapat dijangkau*).

## Penyimpanan TCP mentah (SQLite)

Setiap koneksi yang selesai direlay menulis satu baris ke tabel `raw_tcp_streams` dalam indeks traffic SQLite (`traffic/traffic.go`, `indexSchema`, tanpa migrasi PostgreSQL):

- Kolom: `id` (`tcp-<ms>-<seq>`), `protocol` (`'tcp'`), `host`, `port`, `started_at`, `ended_at`, `duration_ms`, `c2s_bytes`, `s2c_bytes`, `truncated`, `c2s_preview`, `c2s_blob`, `s2c_preview`, `s2c_blob`.
- **Tanpa baris exchange HTTP**: stream TCP mentah tidak pernah menyisipkan data ke `exchanges`.
- **Preview & blob spilling**:
  - Payload per arah hingga `PreviewBytes` (default `8 KiB`) tetap inline di `c2s_preview` / `s2c_preview`.
  - Payload yang melebihi `PreviewBytes` mempertahankan bagian awal sepanjang `PreviewBytes` secara inline dan melakukan spill byte yang ditangkap (hingga `MaxBytesPerDir`) secara atomik (file sementara + rename) ke `_blobs/sha256/`, dengan referensi terdaftar di `blob_refs` menggunakan ID `tcp-*` milik stream tersebut.
  - Jika `MaxBytesPerDir` terlampaui, `truncated = 1` diatur sementara penghitungan total `c2s_bytes` / `s2c_bytes` yang direlay secara tepat tetap berlanjut.

## Batas operasional

| Parameter | Default |
|---|---|
| `MaxConcurrent` | `64` stream aktif (koneksi berlebih menerima `0x01`) |
| `MaxBytesPerDir` | `4 MiB` yang ditangkap per arah |
| `PreviewBytes` | `8 KiB` preview inline per arah |
| `IdleTimeout` | `2m` deadline baca/tulis per arah |
| `HandshakeTimeout` | `10s` untuk greeting, auth, dan permintaan `CONNECT` |
| `DialTimeout` | `30s` timeout koneksi TCP keluar |
| `PaceTimeout` | `30s` batas waktu tunggu egress governor |

Penutupan `Traffic` menghentikan penerimaan koneksi SOCKS5 baru, menutup soket aktif, dan menunggu semua goroutine handler keluar sebelum SQLite ditutup.
