---
name: patch-diff
description: "Gunakan skill ini saat tugasnya memulihkan kerentanan dari perbaikan vendor, seperti CVE dengan patch tetapi tanpa PoC publik, triage Patch Tuesday, celah backport distribusi, atau patch keamanan closed-source yang memerlukan analisis akar penyebab. Bandingkan build yang sudah dipatch dan yang belum dipatch, simpulkan kelas bug dari guard yang ditambahkan, lalu verifikasi dengan PoC yang hanya membuat build yang belum dipatch mengalami crash."
---

# Patch diff (pemulihan N-day dari perbaikan vendor)

Dalam engagement yang **resmi**, pulihkan kerentanan dari perbaikan yang menutupnya: dapatkan build before dan after, selaraskan simbol, lakukan diff pada binernya, baca pemeriksaan tambahan untuk menyimpulkan kelas bug, lalu buktikan bug dengan PoC yang dapat direproduksi di build yang belum dipatch dan berjalan bersih di build yang sudah dipatch. Gerbang kualitas temuan yang berlaku serta gerbang adversarial dalam system prompt Anda berlaku di seluruh proses: crash yang tidak dapat direproduksi saat diminta masih berupa hipotesis.

Atribusi: diadaptasi dari playbook `patch-diff-exploit` milik [zhaoxuya520/reverse-skill](https://github.com/zhaoxuya520/reverse-skill) (MIT License).

## Batasan dan otorisasi

| Diizinkan | Dilarang |
|---|---|
| Diffing dan pengujian build di lab Anda sendiri, di mesin yang tercakup dalam ruang lingkup engagement tertulis, atau di dalam rentang CTF dan benchmark | Menjalankan PoC hasil pemulihan terhadap sistem yang bukan milik Anda, meski program tersebut mencakup bug yang mendasarinya |
| Membuat PoC yang menunjukkan bug (bukti crash, hang, atau kerusakan memori) | Mengubah PoC menjadi payload yang diserahkan sebagai deliverable |
| Mempublikasikan atau melaporkan dengan placeholder `{target}`, `{host}`, `{user}` | Mempublikasikan hostname, IP, atau username tanpa redaksi |

Jika lingkungan tidak memiliki tool yang dibutuhkan suatu langkah (lihat Catatan lingkungan), laporkan celahnya dan berhenti. Jangan pernah mensimulasikan output diff atau memfabrikasi bukti crash.

## Kapan digunakan

1. **CVE diketahui, tanpa PoC publik.** Advisory menyebutkan komponen dan kelas bug, tetapi hanya menyediakan perbaikannya.
2. **Triage Patch Tuesday.** Peringkatkan perbaikan kernel dan driver bulan itu berdasarkan kemungkinan dapat dieksploitasi sebelum berkomitmen pada analisis mendalam.
3. **Celah backport.** Perbaikan mainline sudah digabung, tetapi distribusi, branch LTS, atau kernel OEM belum menerimanya.
4. **Patch keamanan closed-source.** Driver, engine, dan komponen virtualisasi yang dokumentasinya hanya berupa advisory tersebut.

## Metode inti

```text
patched build (after)            unpatched build (before)
        │                               │
        └───────── binary diff ─────────┘
                      │
    function-level diff (matched / unmatched / changed)
                      │
  focus on functions with moderate match scores (0.5 to 0.95)
                      │
  read the new guards: bounds checks, locks, zeroing, refcounts
                      │
   infer the bug class: OOB, race, UAF, info leak, int overflow
                      │
        PoC on the unpatched build
                      │
 verify: unpatched crashes, patched runs clean → bug confirmed
```

Pemetaan pola patch ke kelas bug:

| Guard baru di build yang sudah dipatch | Kelas bug yang mungkin |
|---|---|
| `if (a + b < a)`, `__builtin_add_overflow` | luapan bilangan bulat |
| `KeAcquireSpinLock`, `mutex_lock` | kondisi race (TOCTOU, double free) |
| `if (idx >= MAX)`, `if (len > buf_size)` | pembacaan atau penulisan di luar batas |
| `RtlZeroMemory`, `memset(struct, 0, ...)` | kebocoran informasi dari memori yang belum diinisialisasi |
| `InterlockedDecrement` ditambah pemeriksaan refcount | UAF, bug reference-count |
| `ProbeForRead` / `ProbeForWrite` | pointer user-mode yang belum divalidasi |
| `SeAccessCheck`, pemeriksaan kapabilitas | pemeriksaan izin yang hilang |
| kode IOCTL yang dihapus atau diperketat | pengurangan permukaan serangan (pelajari jalur lamanya) |

## Alur kerja

**Langkah 1: dapatkan build before dan after.**

- Windows: Microsoft Update Catalog untuk paket MSU dari dua build (terakhir yang belum dipatch, pertama yang sudah dipatch); unpack dengan `expand.exe pkg.msu -F:* out\`, lalu `.cab` di dalamnya; ekstrak `ntoskrnl.exe`, `win32kfull.sys`, dan driver yang terdampak.
- Linux: `apt download linux-image-<version>` untuk kedua build, `dpkg-deb -x` masing-masing; pulihkan ELF vmlinux dari `boot/vmlinuz` dengan extract-vmlinux; ambil paket dbgsym yang cocok.
- Perangkat lunak pihak ketiga: arsip vendor untuk installer N-1 dan N.

Catat sha256 untuk setiap artefak; laporan mengutip hash, bukan nama file.

**Langkah 2: selaraskan simbol.**

- Windows: `symchk /v module.dll /s SRV*c:\sym*https://msdl.microsoft.com/download/symbols`.
- Linux: vmlinux ditambah `System.map` atau dbgsym untuk kedua build.

**Langkah 3: lakukan diff.**

- Pilihan yang disarankan di lingkungan ini: `ghidriff old_build new_build -o out/` (Ghidra headless, dapat dipasang melalui pip, laporan markdown).
- BinDiff atau Diaphora hanya jika toolchain IDA/Ghidra dengan export sudah tersedia.

**Langkah 4: temukan perubahannya.** Saring ke fungsi dengan kesamaan kira-kira 0.5 sampai 0.95: fungsi yang identik adalah noise, fungsi yang sangat berbeda biasanya baru atau diganti namanya. Baca kondisi yang ditambahkan, batas loop, dan blok yang dihapus (penghapusan juga merupakan petunjuk). Nilai berdasarkan control flow dan data flow, bukan diff tingkat token; patch membawa cleanup dan rename yang tidak terkait.

**Langkah 5: tulis dan verifikasi PoC.**

- Integer overflow: nilai batas (`INT_MAX-1`, `0xFFFFFFFF`).
- Race: thread konkuren yang terus-menerus membuka dan menutup jalur open/close plus ioctl.
- UAF: spray, free, reuse.
- OOB: panjang atau indeks tepat melewati guard.

Jalankan harness yang sama terhadap build yang sudah dipatch dan konfirmasi hasil bersihnya; build yang sudah dipatch yang belum diuji tidak membuktikan apa pun, karena crash bisa saja berasal dari lingkungan.

## Peringatan

- **Patch dapat memperkecil permukaan serangan, bukan memperbaiki bug.** Cacat aslinya mungkin masih dapat dicapai dari jalur lain; perlakukan perbaikan sebagai petunjuk, bukan kebenaran mutlak.
- **Mitigasi bukan perbaikan.** Instrumentasi CFG/XFG seperti `_guard_xfg_dispatch_icall_fptr` adalah hardening, bukan perbaikan akar penyebab.
- **Churn compiler adalah noise pada diff.** Bandingkan build dari toolchain yang sama; jangan pernah melakukan diff antar versi compiler utama yang berbeda.
- **Anonimkan sebelum apa pun meninggalkan lab.**

## Catatan lingkungan untuk platform ini

- Server MCP rea (`mcp__rea__*`) membuka file secara read-only di host dan tidak pernah mengeksekusi target. Gunakan untuk pertanyaan tentang struktur, string, dan simbol pada kedua build; file harus berada di bawah shared data mount dan rea mengambil path sisi host.
- `ghidriff` membutuhkan Java dan instalasi Ghidra. Verifikasi ketersediaannya sebelum menjanjikan diff; jika tidak ada toolchain diff, katakan demikian dan berhenti.
- Eksekusi PoC harus dilakukan di VM lab yang resmi, bukan di container tugas.

## Pemeriksaan mandiri sebelum selesai

- [ ] setiap langkah alur kerja benar-benar dieksekusi, bukan hanya dibaca
- [ ] diff, kelas bug yang disimpulkan, dan artefak PoC berada di direktori kerja beserta hash-nya
- [ ] build yang sudah dipatch benar-benar diuji dan hasil bersihnya tercatat
