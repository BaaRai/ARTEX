# Opt-in SOCKS5 UDP ASSOCIATE dan perekaman UDP mentah (P4.1c)

ARTEX menambahkan **RFC 1928 `UDP ASSOCIATE` (`0x03`)** dan **IPv4 terlebih dahulu** pada listener inbound SOCKS5 opt-in, menegakkan kebijakan tujuan per datagram, dan merekam datagram yang diteruskan secara terpisah dari lalu lintas HTTP di SQLite. UDP transparan (`IP_RECVORIGDSTADDR`) berada di luar cakupan di sini dan direncanakan secara terpisah (C2).

## Konfigurasi opt-in (nonaktif secara default)

| Variabel lingkungan | Bawaan | Perilaku |
|---|---|---|
| `ARTEX_SOCKS5_UDP_ENABLED` | tidak diset (nonaktif) | Setel ke `1` / `true` / `on` / `yes` untuk mengaktifkan RFC 1928 `UDP ASSOCIATE` pada listener SOCKS5 (mulai listener SOCKS5 pada `ARTEX_SOCKS5_ADDR` atau `127.0.0.1:1080` kecuali `ARTEX_SOCKS5_ENABLED` secara eksplisit disetel ke `0`/`false`/`off`/`no`). |
| `ARTEX_SOCKS5_ENABLED` | tidak diset (nonaktif) | Nilai eksplisit `0` / `false` / `off` / `no` menonaktifkan seluruh listener SOCKS5 (TCP dan UDP) meskipun `ARTEX_SOCKS5_UDP_ENABLED` disetel. |
| `ARTEX_SOCKS5_ADDR` | `127.0.0.1:1080` | Alamat bind untuk listener kontrol TCP SOCKS5; soket relay UDP IPv4 per asosiasi bind pada antarmuka IPv4 lokal yang sama dengan port efemeral (`:0`). |

- **Flag nonaktif berarti tidak ada listener**:
  - Dengan semua flag SOCKS5 tidak diset/nonaktif, tidak ada listener SOCKS5 dan tidak ada soket relay UDP yang dimulai.
  - Dengan TCP SOCKS5 aktif dan `ARTEX_SOCKS5_UDP_ENABLED` nonaktif, `UDP ASSOCIATE` (`0x03`) ditolak dengan balasan RFC 1928 `0x07` (*perintah tidak didukung*) dan tidak ada soket UDP yang dibuka.
- **Memerlukan traffic recorder**: seperti P4.1a dan P4.1b, server hanya memulai listener SOCKS5 ketika traffic recorder aktif (di dalam blok traffic proxy di `server/manager.go`).
- **Hanya klien loopback**: seperti dijelaskan di [docs/traffic-socks5.md](traffic-socks5.md), koneksi kontrol yang meminta `UDP ASSOCIATE` hanya diterima dari klien loopback, metode autentikasi apa pun yang ditawarkannya.

## Cakupan protokol dan masa berlaku

- **IPv4 terlebih dahulu**:
  - `UDP ASSOCIATE` menerima permintaan IPv4 (`0x01`) dan domain (`0x03`) (termasuk `0.0.0.0:0` menurut RFC 1928 §4). Permintaan `UDP ASSOCIATE` IPv6 (`0x04`) mengembalikan `0x08` (*tipe alamat tidak didukung*); tujuan datagram UDP IPv6 dibuang.
  - Setiap header datagram UDP klien (`RSV=0x0000`, `FRAG=0x00`, `ATYP=0x01` IPv4 atau `ATYP=0x03` domain yang diresolusi ke IPv4) diurai secara individual.
- **Tidak ada perakitan ulang fragmentasi**:
  - Menurut RFC 1928 §7, datagram dengan `FRAG != 0` dibuang tanpa perakitan ulang.
  - Setiap datagram `FRAG == 0` yang diteruskan (dan setiap datagram balasan upstream) direkam saat tiba tanpa perakitan ulang lintas datagram.
- **Pinning sumber klien**:
  - Datagram UDP klien yang masuk pada port relay efemeral hanya diterima dari alamat klien IPv4 yang diharapkan (`DST.ADDR`/`DST.PORT` yang diberikan dalam `UDP ASSOCIATE`, atau IP peer koneksi kontrol TCP yang dipin pada datagram valid pertama).
  - Datagram balasan upstream hanya diterima dari tujuan (`ip:port`) tempat asosiasi sebelumnya meneruskan datagram yang diizinkan.
- **Terikat pada koneksi kontrol TCP**:
  - Penutupan koneksi kontrol TCP SOCKS5 segera menutup kedua soket UDP dan mengakhiri asosiasi.
  - Melebihi `UDPIdleTimeout`, `UDPMaxDatagrams`, atau `UDPMaxBytes`, atau memanggil `Traffic.Close()`, juga menutup asosiasi dan koneksi kontrol TCP-nya dengan bersih.

## Penegakan kebijakan per tujuan datagram

Sebelum meneruskan **setiap** datagram UDP dari klien ke server ke `(host, port)`:

1. **Target gate (`intercept.Interceptor.ResolveUDP4` / `intercept.PinnedUDP4Resolver`)**: menegakkan aturan blokir aset global (domain, IP, dan CIDR, sebelum dan sesudah resolusi DNS IPv4 terkini) dan pin/pengecualian `intercept.TargetScope` yang aktif, lalu mengembalikan `*net.UDPAddr` IPv4 yang terverifikasi.
2. **Egress governor (`egress.Do(egress.Current(), ...)`)**: menegakkan profil noise aktif (`PaceTimeout`, bawaan `30s`) sebelum pengiriman.
3. **Fail-closed drop (tidak ada passthrough secara diam-diam)**: setiap datagram yang tujuannya ditolak oleh target gate, gagal pada resolusi DNS/IPv4, atau ditolak oleh egress governor akan **dibuang** tanpa mengirim byte ke upstream dan tanpa merekam datagram yang diteruskan. Datagram yang diizinkan berikutnya pada asosiasi yang sama berlanjut secara normal.

## Penyimpanan UDP mentah (SQLite)

Setiap datagram yang diteruskan menulis satu baris ke tabel `raw_udp_datagrams` dalam indeks lalu lintas SQLite (`traffic/traffic.go`, `indexSchema`, tanpa migrasi PostgreSQL):

- Kolom: `id` (`udp-<ms>-<seq>`), `association_id` (`udpa-<ms>-<seq>`), `protocol` (`'udp'`), `host`, `port`, `direction` (`'c2s'` | `'s2c'`), `ts` (milidetik unix), `size`, `preview`, `blob`.
- **Tidak ada baris exchange HTTP**: datagram UDP mentah tidak pernah dimasukkan ke `exchanges`.
- **Preview dan spilling blob secara atomik**:
  - Payload hingga `UDPPreviewBytes` (bawaan `8 KiB`) tetap inline di `preview`.
  - Payload di atas `UDPPreviewBytes` mempertahankan bagian awal sepanjang `UDPPreviewBytes` secara inline dan melakukan spill payload datagram penuh secara atomik (temp file + rename) ke `_blobs/sha256/` dengan referensi yang terdaftar di `blob_refs` dengan ID `udp-*` dari datagram tersebut.

## Batas operasional

| Parameter | Bawaan |
|---|---|
| `MaxConcurrent` | `64` stream TCP aktif + asosiasi UDP gabungan |
| `UDPMaxDatagrams` | `1000` datagram yang diteruskan (`c2s` + `s2c`) per asosiasi |
| `UDPMaxBytes` | `4 MiB` byte payload yang diteruskan (`c2s` + `s2c`) per asosiasi |
| `UDPPreviewBytes` | `8 KiB` pratinjau inline per datagram sebelum spill blob |
| `UDPIdleTimeout` | `2m` timeout inaktivitas per asosiasi |
| `HandshakeTimeout` | `10s` untuk greeting, auth, dan permintaan `UDP ASSOCIATE` |
| `DialTimeout` | `30s` batas target gate / pencarian DNS per datagram |
| `PaceTimeout` | `30s` batas tunggu egress governor per datagram |
