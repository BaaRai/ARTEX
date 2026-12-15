# TCP masuk transparan Linux yang opt-in dan perekaman TCP mentah (P4.1b)

ARTEX menyertakan **listener TCP masuk transparan IPv4 khusus Linux yang opt-in** di `traffic/` yang menerima koneksi yang dialihkan oleh rule `REDIRECT` pada `iptables` atau `nftables`, membaca kembali tujuan IPv4 asli setiap socket melalui `getsockopt(SOL_IP, SO_ORIGINAL_DST)`, menerapkan target gate dan egress governor yang sudah ada sebelum melakukan dial, serta mencatat koneksi tersebut di `raw_tcp_streams` pada SQLite.

## Konfigurasi opt-in (nonaktif secara default)

| Variabel lingkungan | Nilai bawaan | Perilaku |
|---|---|---|
| `ARTEX_TRANSPARENT_TCP_ENABLED` | tidak diatur (nonaktif) | Atur ke `1` / `true` / `on` / `yes` untuk memulai listener TCP transparan pada `127.0.0.1:1081` (loopback IPv4). Nilai eksplisit `0` / `false` / `off` / `no` memaksanya nonaktif meskipun `ARTEX_TRANSPARENT_TCP_ADDR` diatur. |
| `ARTEX_TRANSPARENT_TCP_ADDR` | `127.0.0.1:1081` | Alamat bind TCP IPv4 eksplisit; mengatur nilai yang tidak kosong juga mengaktifkan listener kecuali `ARTEX_TRANSPARENT_TCP_ENABLED` bernilai false secara eksplisit. Gunakan `0.0.0.0:1081` hanya saat mengalihkan traffic dari interface lain (`PREROUTING`) dan lindungi port tersebut dengan firewall host. |

- **Flag nonaktif**: tidak ada listener TCP transparan yang dimulai, tidak ada rule firewall yang diubah, dan proxy MITM HTTP tetap sama.
- **Memerlukan traffic recorder**: server hanya memulai listener TCP transparan ketika traffic recorder diaktifkan (di dalam blok proxy traffic pada `server/manager.go`). Jika pencatatan traffic dinonaktifkan, mengatur variabel lingkungan ini tidak membuka listener.
- **Khusus Linux**: pada sistem operasi non-Linux (`windows`, `darwin`), membiarkan flag nonaktif tidak melakukan apa pun; mengaktifkannya secara eksplisit mencatat `ErrTransparentTCPNotLinux` di log dan membiarkan listener dinonaktifkan.
- **Khusus IPv4 (IPv6 tidak tercakup)**: P4.1b hanya membaca kembali `SO_ORIGINAL_DST` (`SOL_IP`, `AF_INET`) untuk socket TCP IPv4. IPv6 (`IP6T_SO_ORIGINAL_DST`) **tidak tercakup**; alamat bind IPv6 dan socket IPv6 ditolak.
- **Firewall tidak pernah diubah oleh ARTEX**: ARTEX tidak pernah memasang, mengubah, atau menghapus rule `iptables`/`nftables`. Root atau `CAP_NET_ADMIN` hanya diperlukan oleh operator saat memasang dan membersihkan rule redirect pada host, tidak pernah untuk menjalankan ARTEX itu sendiri.

## Rule firewall dan pembersihan (dikelola operator)

Pilih **salah satu** antara `iptables` **atau** `nftables`. Selalu kecualikan UID yang menjalankan ARTEX (contoh: `artex`) dari rule redirect `OUTPUT` lokal agar dial keluar ARTEX sendiri tidak kembali ke listener transparan.

### Opsi 1: `iptables` (REDIRECT `OUTPUT` lokal IPv4)

Pasang pada chain khusus agar pembersihannya bersifat atomik:

```bash
# Requires root or CAP_NET_ADMIN
sudo iptables -t nat -N ARTEX_TRANSPARENT
# Never redirect ARTEX's own outbound dials or loopback traffic
sudo iptables -t nat -A ARTEX_TRANSPARENT -m owner --uid-owner artex -j RETURN
sudo iptables -t nat -A ARTEX_TRANSPARENT -d 127.0.0.0/8 -j RETURN
# Example: redirect outbound TCP to lab target 198.51.100.0/24 into ARTEX on 127.0.0.1:1081
sudo iptables -t nat -A ARTEX_TRANSPARENT -p tcp -d 198.51.100.0/24 -j REDIRECT --to-ports 1081
sudo iptables -t nat -A OUTPUT -p tcp -j ARTEX_TRANSPARENT
```

Pembersihan (penghapusan persis):

```bash
sudo iptables -t nat -D OUTPUT -p tcp -j ARTEX_TRANSPARENT
sudo iptables -t nat -F ARTEX_TRANSPARENT
sudo iptables -t nat -X ARTEX_TRANSPARENT
```

*(Untuk traffic yang masuk melalui interface lain, misalnya container atau VM yang di-route, gunakan bind `ARTEX_TRANSPARENT_TCP_ADDR=0.0.0.0:1081`, pasang `ARTEX_TRANSPARENT` pada `PREROUTING` bukan `OUTPUT`, dan drop paket langsung yang tidak di-redirect ke port 1081 pada firewall host.)*

### Opsi 2: `nftables` (REDIRECT `OUTPUT` lokal IPv4)

Pasang pada tabel khusus agar pembersihannya cukup satu perintah:

```bash
# Requires root or CAP_NET_ADMIN
sudo nft -f - <<'NFT'
table ip artex_transparent {
  chain output {
    type nat hook output priority -100; policy accept;
    meta skuid "artex" return
    ip daddr 127.0.0.0/8 return
    ip daddr 198.51.100.0/24 tcp redirect to :1081
  }
}
NFT
```

Pembersihan (penghapusan persis):

```bash
sudo nft delete table ip artex_transparent
```

## Penegakan policy, loop guard, dan penyimpanan (bersama dengan P4.1a)

Untuk setiap koneksi TCP yang diterima:

1. **Pemulihan tujuan asli**: membaca `getsockopt(SOL_IP, SO_ORIGINAL_DST)` menggunakan `HandshakeTimeout` (default `10s`), mengurai `struct sockaddr_in` (menolak buffer pendek, family non-`AF_INET` termasuk IPv6, port `0`, dan `0.0.0.0`), serta menolak **self-redirect** (koneksi langsung yang tidak di-redirect dan `SO_ORIGINAL_DST` sama dengan alamat/port listener itu sendiri) sebelum melakukan dial.
2. **Egress governor (`egress.Do(egress.Current(), ...)`)**: menerapkan profil noise aktif (`PaceTimeout`, default `30s`) sebelum melakukan dial.
3. **Target gate (`intercept.Interceptor.DialSOCKS5` / `intercept.PinnedDialer`)**: menerapkan rule blokir aset global dan pin/pengecualian `intercept.TargetScope` yang diaktifkan sebelum membuka socket keluar mana pun. Karena listener transparan hanya mengetahui IP tujuan hasil pemulihan (tidak pernah hostname DNS), rule blokir atau allow berbasis hostname tidak dapat cocok; yang berlaku adalah rule IP dan CIDR. Koneksi yang ditolak ditutup segera tanpa melakukan dial dan tanpa menulis baris store.
4. **Relay dan batasnya**: menggunakan kembali relay P4.1a yang menangani half-close (`CloseWrite`) dan default berikut (`MaxConcurrent=64`, `MaxBytesPerDir=4 MiB`, `PreviewBytes=8 KiB`, `IdleTimeout=2m`, `HandshakeTimeout=10s`, `DialTimeout=30s`, `PaceTimeout=30s`).
5. **Penyimpanan SQLite**: mencatat satu baris per koneksi yang selesai di `raw_tcp_streams` (`protocol='tcp'`, spill atomik temp+rename `_blobs/sha256/` + `blob_refs`), dengan **nol baris `exchanges` HTTP** dan **tanpa migrasi PostgreSQL**.

Penutupan `Traffic` menghentikan penerimaan koneksi transparan baru, menutup socket aktif, dan menunggu semua goroutine handler keluar sebelum menutup SQLite.
