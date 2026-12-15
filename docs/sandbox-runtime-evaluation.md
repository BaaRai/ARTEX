# Evaluasi runtime sandbox: keputusan saat ini dan riset historis

Diperiksa ulang pada 2026-12-02 terhadap main
[`8f91643`](https://github.com/BaaRai/ARTEX/tree/8f91643).
**Backend eksekusi saat ini: Docker, sudah terintegrasi di upstream.**
Dokumen pendamping: [status ruang lingkup/audit](managed-execution-scope-and-audit.md) dan
[keputusan backend](bubblewrap-backend-plan.md).

## Bukti dan ruang lingkup

Riset sebelumnya pada 2026-11-27 membandingkan SRT, Go/bubblewrap, dan opsi
runtime atau orkestrasi lain. Riset itu mendahului arsitektur eksekusi tugas
Docker upstream saat ini dan memilih adapter bubblewrap baru. Pilihan tersebut
sudah tidak berlaku; pilihan itu tidak boleh disajikan sebagai prasyarat
implementasi yang masih tertunda.

Riset terperinci yang bertanggal itu tersimpan di
[evaluasi sebelumnya](https://github.com/renaesop/ARTEX/blob/bd3547a3d65a609a2d5483a3593ce1113f7c8de7/docs/sandbox-runtime-evaluation.md).
Nomor paket/rilis, klaim fitur vendor, dan batasan Windows di dalamnya adalah
potret historis, bukan rekomendasi versi saat ini atau kualifikasi baru.
Revisi ini memeriksa keadaan source/PR ARTEX; revisi ini tidak mengulang setiap
survei vendor, menginstal runtime alternatif, atau menjalankan benchmark
containment lintas platform yang baru.

## Mengapa keputusan berubah

Main sudah menyediakan runner Go dengan autentikasi, Docker worker dan network
per tugas, proxy yang menegakkan ruang lingkup, default isolasi, pengemasan
image, dan pembersihan lifecycle. [#764](https://github.com/BaaRai/ARTEX/pull/764)
sekarang sudah digabungkan. Membangun bridge supervisor/gateway privat
bubblewrap secara paralel akan menduplikasi banyak pekerjaan yang sudah selesai
dan menambah kontrak lifecycle/support lain.

Pekerjaan yang tersisa terutama mencakup konsistensi kebijakan, bukti yang
tepercaya, investigasi, pencabutan, dan kualifikasi. Mengganti primitive
containment sendiri tidak menyediakan fitur tersebut. Perbandingan yang berguna
karena itu adalah apakah alternatif menutup celah terukur yang konkret, bukan
apakah alternatif itu cocok dengan rencana lama atau kebetulan menggunakan Go.

Docker tidak dinyatakan unggul secara universal, dan integrasi yang ada bukan
bukti kualifikasi keamanan yang lengkap. Terus perkuat implementasi saat ini
terhadap jaminan yang dinyatakannya. Perbedaan persis antara main dan
[#596](https://github.com/BaaRai/ARTEX/pull/596) yang masih tertunda
dipertahankan dalam
[matriks penyelesaian](managed-execution-scope-and-audit.md#completion-assessment).

## Empat klaim portabilitas yang berbeda

1. Controller ARTEX terkompilasi dan berjalan di OS host.
2. Kliennya dapat menghubungi runner atau layanan sandbox dari OS tersebut.
3. Backend benar-benar membuat dan menegakkan batas eksekusi di OS tersebut.
4. Batas tersebut menjalankan OS guest/tool dan rangkaian tool yang diperlukan.

API Go atau ZIP Windows tidak membuktikan isolasi Windows natif. Container Linux
Docker menjalankan tool Linux meskipun controller berada di tempat lain.
Artefak build, ketersediaan source, dan startup yang berhasil bukan penerimaan
runtime. Pertahankan build controller Linux amd64/arm64, macOS amd64/arm64, dan
Windows amd64; kualifikasi platform executor yang sebenarnya secara terpisah.
Pengujian x86_64 cc01 tidak mensertifikasi ARM64, Desktop/WSL, container
bersarang, atau runner remote sembarang.

## Alternatif yang dipertahankan untuk kebutuhan yang terbukti

- Adapter lokal yang ringan, termasuk arah bubblewrap sebelumnya, dapat
  dipertimbangkan kembali bila deployment yang didukung benar-benar tidak dapat
  menggunakan kontrak Docker. Adapter itu memerlukan lifecycle, policy
  transport, kapabilitas, dan pengujian sendiri.
- Backend macOS/Windows natif harus memenuhi persyaratan credential, proses,
  file, network, dan tool host yang sebenarnya. Jangan mewarisi klaim
  kualifikasi dari SDK, keberadaan helper dalam arsip, atau implementasi Linux.
- Profil VM/runtime yang lebih kuat dapat dievaluasi untuk model ancaman yang
  eksplisit. Profil tersebut bukan pengganti kebijakan, batas prompt, atau
  provenance bukti.
- Platform fleet dan sistem orkestrasi menjadi relevan bila penjadwalan,
  snapshot, atau pool remote merupakan kebutuhan konkret. Platform dan sistem
  tersebut tidak diperlukan semata-mata untuk memperbarui desain ini atau
  menyelesaikan jalur audit Docker yang ada.

Revisi desain ini tidak memperkenalkan dependensi baru pada bwrap, Node/SRT,
Fence, VMM, atau layanan orkestrasi. Dependensi frontend dan tool yang ada
tetap memiliki persyaratannya sendiri. Pemilihan di masa mendatang harus
memeriksa kembali sumber resmi terkini dan artefak yang didukung kandidat,
bukan menggunakan kembali survei historis sebagai dukungan keamanan saat ini.

## Kriteria penerimaan untuk setiap profil eksekusi yang didukung

- Sebutkan versi runtime/image/platform/kapabilitas, pemilik perawatan, jalur
  instalasi yang didukung, dan prosedur upgrade/rollback yang kompatibel.
- Uji kegagalan admission dan kapabilitas yang tidak didukung tanpa fallback
  host atau privileged yang diam-diam. Nilai konfigurasi saja tidak membuktikan
  batas efektif.
- Verifikasi pemisahan tugas, batas environment/credential, dan kepemilikan
  eksekusi yang sebenarnya. Nyatakan apakah worker konkuren dalam satu tugas
  berbagi batas yang sama.
- Periksa ruang lingkup final-dial, redirect, aturan DNS/address, upstream
  proxy, pencabutan langsung, dan kanal berumur panjang di seluruh jalur
  terkelola yang dinyatakan.
- Nyatakan visibilitas dan kompatibilitas TLS secara eksplisit. Inspeksi HTTPS
  sendiri tidak menerapkan kebijakan URL/method, dan trafik opaque tidak dapat
  menyediakan URL path.
- Uji metadata capture-off, atribusi, retry/restart, kehilangan terbatas,
  semantik durability, dan investigasi dari tujuan yang dilaporkan hingga
  tindakan.
- Verifikasi pembersihan timeout/cancel/delete, state retry yang dipertahankan,
  dan akuntansi sumber daya agregat. Pertahankan anggaran scheduler yang ada
  dan semantik approval.
- Gunakan fixture prompt-injection/deception yang inert dan A→B. Bedakan
  observasi dari klaim target dan efek remote; jangan menjanjikan imunitas
  model, pengenalan honeypot otomatis, atau pencegahan lengkap callback melalui
  kanal yang diizinkan.

Kriteria ini tetap berlaku untuk Docker. Mekanika runtime yang sudah selesai
dan kontrak produk/keamanan yang belum terpenuhi harus dinilai secara terpisah.
Rencana lama dengan empat PR yang tetap itu bukan checklist implementasi untuk
upstream saat ini.
