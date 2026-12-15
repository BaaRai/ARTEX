# Stdio MCP terbatas per tugas (Docker)

Dengan `ARTEX_SANDBOX=required`, stdio MCP berjalan dalam container khusus
untuk setiap tugas dan nama MCP. Konfigurasi administrator runner menentukan
image, command, argumen, environment, dan batas memori. Tugas/LLM tidak dapat
mengirimkan image, command, mount, atau opsi Docker melalui MCP API. MCP
HTTP/SSE tetap menggunakan transport remote yang ada. Kubernetes tidak
didukung oleh runtime opsional ini; runtime ini mengembalikan error eksplisit
tanpa fallback panel.

## Contoh REA opsional

Build pada Docker engine yang digunakan runner:

```sh
docker build -f Dockerfile.mcp-rea --target rea -t artex-mcp-rea:local .
```

Contoh ini memasang pohon dependensi REA 6.8.0 yang dipin di lockfile dengan
lifecycle script yang dinonaktifkan, Node, JDK 21 lengkap, dan JAR JADX MCP
yang terverifikasi checksum pada saat build. Contoh ini mencakup analisis
APK/JADX statis dan shim klien adb yang dipin dan digunakan dengan endpoint
server ADB yang dikonfigurasi runner (lihat akses Android ADB di
[SANDBOX.md](SANDBOX.md#android-adb-endpoint-worker-and-rea-mcp)); emulator dan
perangkat Android sendiri, Ghidra, dan provider REA opsional lain tidak
disediakan oleh contoh ini. Instalasi paket atau akses registry tidak
diperlukan untuk menjalankannya.

Buat file administrator runner, misalnya `mcp-profiles.json`:

```json
{
  "rea": {
    "image": "artex-mcp-rea:local",
    "command": "/usr/local/bin/rea-task",
    "args": ["mcp"],
    "env": {
      "REA_JADX_HEAP_MIB": "2048"
    },
    "memory_mib": 4096
  }
}
```

Gunakan digest image immutable untuk production. Pasang file di luar semua
workspace tugas, hanya dapat dibaca oleh administrator/runner. Untuk Compose,
tambahkan override (path host absolut di bawah ini adalah contoh):

```yaml
services:
  artex-runner:
    environment:
      ARTEX_MCP_PROFILES_FILE: /etc/artex/mcp-profiles.json
    volumes:
      - /srv/artex/mcp-profiles.json:/etc/artex/mcp-profiles.json:ro
```

Buat ulang runner untuk memuat ulang profil. File yang hilang/tidak valid
akan menggagalkan startup runner; jika tidak diatur, kemampuan ini
dinonaktifkan. Image harus sudah ada di Docker engine runner; runner tidak
menarik image arbitrer berdasarkan permintaan.

Di halaman manajemen MCP, daftarkan server stdio bernama **rea**, masukkan
`/usr/local/bin/rea-task` sebagai command dan `mcp` sebagai argumennya (form
yang ada mengharuskan command), lalu kaitkan ke agent yang diinginkan
menggunakan pengaturan visibilitas MCP yang ada. Nilai command/args/env di
database **tidak digunakan** untuk eksekusi sandbox: profil runner dengan
nama yang sama menjadi acuan utama. Field tersebut tetap berlaku saat sandbox
nonaktif. Global Refresh tidak dapat menemukan tool lokal tugas tanpa tugas;
tool ditemukan pada run tugas pertama. Chat mandiri tanpa konteks tugas tidak
memulai container. Tool agent tidak dapat membuat/memutakhirkan profil runtime
ini; operator yang mendaftarkan server melalui halaman manajemen.

## Image dan file MCP lain

Target `runtime` dari `Dockerfile.mcp-rea` menyediakan bridge, exec wrapper,
Node, dan Python. Turunkan image yang dibangun administrator darinya dan
pasang server stdio yang dipilih. Image harus mencakup
`/usr/local/bin/artex-mcp-bridge` dan `/usr/local/bin/artex-exec-wrap`,
mendukung uid/gid 10001 dan rootfs read-only, serta tidak boleh
mendeklarasikan `VOLUME` tambahan. Executable harus berada di dalam image,
bukan di direktori tugas yang dapat ditulis. Environment profil bersifat
eksplisit (tanpa pewarisan env panel) dan mengikuti validasi nama terlarang
yang sudah ada di runner.

Bash dan MCP sama-sama melihat direktori tugas yang sama di `/workspace`.
Gunakan path relatif atau `/workspace/input.apk`, sesuai yang dinyatakan
dalam prompt tugas. Argumen MCP diteruskan tanpa perubahan. Tugas lain,
kunci panel, dan socket Docker tidak di-mount. `/tmp` dan `/home/exec` untuk
scratch adalah tmpfs terbatas dengan `noexec`; contoh REA menyimpan cache
yang lebih besar di workspace tugasnya.

Argumen bridge berisi konfigurasi profil dan input panggilan yang di-encode
base64. Base64 adalah encoding transport, bukan enkripsi: proses dalam
container MCP yang sama dan administrator host/Docker tepercaya dapat
membacanya. Hal ini berada dalam batas kepercayaan: server MCP yang
dikonfigurasi sudah menerima nilai tersebut, dan tugas lain serta Bash
menggunakan namespace PID terpisah. Environment profil saat ini menolak nama
bergaya kredensial (`*_KEY`, `*_TOKEN`, `*_PASSWORD`, `*_SECRET`) serta
kredensial panel/runner. Jangan gunakan mekanisme profil ini untuk memasok
secret server.

Container MCP hanya bergabung ke jaringan internal tugas dan mewarisi egress
proxy terbatas tugas tersebut. Klien jaringan harus mengikuti environment
proxy HTTP(S)/SOCKS; egress langsung tetap diblokir. Container menggunakan
init Docker untuk reap child process, tanpa capabilities atau privilege
escalation. Setiap profil memiliki batas memori independen dan batas tetap
2-CPU/256-PID; swap dinonaktifkan untuk profil tersebut. Ini bukan reservasi
sumber daya untuk seluruh host: operator harus memperhitungkan total
tugas/profil aktif dan menyisakan headroom untuk memori native JVM. Container
MCP menggunakan `memory_mib` per profil secara independen dari
[batas memori worker Docker](SANDBOX.md#worker-memory-limits).

## Sesi, kegagalan, dan verifikasi

Panggilan ke satu tugas/nama diserialisasi dan menggunakan kembali satu sesi
stdio. Runner memulihkan kepemilikan container setelah restart; profil yang
berubah menggantikan sesi tersebut pada penggunaan berikutnya. Pause/delete
menghapus semua container MCP untuk tugas tersebut, termasuk child yang
detached. Respons yang gagal karena transport/deadline/ukuran berlebih hanya
mereset container MCP tersebut, dengan tetap mempertahankan Bash dan file
tugas; state analisis yang terbuka harus dibuat lagi setelah itu. Panggilan
tidak pernah diputar ulang secara otomatis.

Isolasi sumber daya tidak memperbaiki pencarian file tanpa batas atau
ekspansi data rekursif, dan juga tidak membuktikan bahwa exit 137 generik
tersebut adalah OOM. Penjadwalan global dan telemetri OOM cgroup tetap
menjadi pekerjaan terpisah (lihat issue #945).

Tes fixture live menggunakan workspace sementara dan nama container unik:

```sh
docker build -f Dockerfile.mcp-rea --target runtime -t artex-mcp-runtime:test .
docker build -f Dockerfile.egress-proxy -t artex-egress-proxy:local .
ARTEX_MCP_TEST_IMAGE=artex-mcp-runtime:test go test -race ./sandbox -run TestDockerMCPIsolation -count=1 -v
```

Tes ini memeriksa penggunaan ulang/pemulihan state, pemisahan tugas,
visibilitas workspace, panggilan konkuren, input besar, penolakan proxy,
batas sumber daya, dan pembersihan timeout/crash/OOM/pause/delete. Tes ini
tidak membuat permintaan ke target bisnis. Untuk memverifikasi image REA
opsional, jalankan
`ARTEX_REA_TEST_IMAGE=artex-mcp-rea:local go test ./sandbox -run TestDockerREAImage -count=1 -v`;
pengujian ini memeriksa APK sintetis yang hanya berisi resource sebanyak dua
kali menggunakan JDK/JADX bawaan.
