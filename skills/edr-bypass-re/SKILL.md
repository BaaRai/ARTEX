---
name: edr-bypass-re
description: "Gunakan skill ini untuk pekerjaan simulasi adversari yang berizin dan harus memahami serta mengevaluasi telemetri pertahanan endpoint: memetakan apa yang sebenarnya dipantau oleh EDR atau AV (hook user-mode, callback kernel, provider ETW, AMSI), mensurvei hook yang terpasang dari memori, dan mengevaluasi kombinasi penanggulangan di lab terisolasi, dipetakan ke MITRE ATT&CK T1562."
---

# EDR Bypass RE (analisis telemetri pertahanan untuk simulasi adversari yang berizin)

Balik implementasi pembela terlebih dahulu, lalu pertimbangkan penanggulangannya. Skill ini mencakup paruh RE (apa yang dipantau EDR dan bagaimana komponennya dibangun) dan paruh evaluasi (kelas penanggulangan mana yang mengalahkan telemetri mana, yang diverifikasi di lab terisolasi). Skill ini dipetakan ke MITRE ATT&CK T1562 (Impair Defenses), T1562.001 dan T1562.006, dengan T1055 dan T1027 sebagai teknik terkait.

Atribusi: diadaptasi dari playbook `edr-bypass-re` milik [zhaoxuya520/reverse-skill](https://github.com/zhaoxuya520/reverse-skill) (Lisensi MIT).

## Batasan (baca terlebih dahulu)

- Hanya lingkungan yang berizin: mesin lab dan VM milik Anda sendiri, atau host yang tercakup dalam ruang lingkup engagement tertulis (SoW, kontrak pengujian, pernyataan ruang lingkup program). Semua yang ada di sini tidak boleh pernah diterapkan pada sistem yang tidak dimiliki atau berada di luar ruang lingkup.
- Hasil akhirnya adalah pengukuran dan laporan: sumber telemetri mana yang mendeteksi teknik mana, pada tahap apa, dan dengan fidelitas apa. Temuan disampaikan melalui kanal responsible disclosure milik engagement.
- Tugas ARTEX berjalan di kontainer Linux. Setiap langkah di sini memerlukan VM lab Windows yang berizin dan dapat dijangkau dari lingkungan tugas; jika tidak ada yang disediakan, laporkan celahnya dan berhenti. Jangan pernah mensimulasikan observasi yang tidak Anda lakukan.
- Laporkan placeholder saja: `{target_ip}`, `{hostname}`, `{user}`. Anonimkan sebelum apa pun meninggalkan lab.

## Jenis tugas yang berlaku

1. Penilaian purple-team dan celah deteksi: ukur apa yang sebenarnya ditangkap oleh EDR yang diterapkan.
2. Evaluasi keamanan produk: uji produk endpoint Anda sendiri terhadap kelas teknik yang dikenal.
3. Skenario CTF atau latihan yang membutuhkan eksekusi pada host yang diperkeras, sesuai aturan latihan.

Tidak berlaku: pengelakan terhadap sistem di luar izin tertulis; pembuatan malware yang didistribusikan secara massal; engagement apa pun yang tujuannya intrusi dan bukan pengukuran.

## Empat permukaan telemetri dan kelas penanggulangan

```text
EDR monitoring surface             countermeasure class (lab evaluation)
──────────────────────             ─────────────────────────────────────
user-mode ntdll inline hooks   ◄─► fresh ntdll copy from disk (unhook)
                                   direct or indirect syscall stubs with
                                   dynamically resolved SSNs
                                   hardware-breakpoint redirection

kernel callbacks (process,     ►─► call-stack spoofing; routing through
thread, image, registry)           legitimate trigger chains instead of
                                   direct invocation

ETW telemetry (Threat-         ◄─► EtwEventWrite patching; provider
Intelligence and others)           teardown via NtTraceControl

AMSI scanning (amsi.dll)       ◄─► AmsiScanBuffer patching; hardware-
                                   breakpoint redirection; loading a
                                   clean amsi.dll copy
```

Pengetahuan kerja:

- EDR bukan kotak hitam. DLL user-mode dan providernya dapat dimuat ke IDA atau Ghidra dan dibaca seperti binary lain; rea dapat membantu memeriksa struktur statis pada salinan sisi host.
- Kelas penanggulangan harus dikombinasikan: setiap permukaan memerlukan jawabannya sendiri, dan urutan menjadi penting. Membungkam telemetri sebelum unhooking mencegah alert unhook muncul terlebih dahulu.
- EDR modern memperlakukan ETW dan callback kernel sebagai medan utama; unhooking user-mode saja adalah jawaban yang sudah ketinggalan zaman.

## Alur kerja

**Langkah 1: identifikasi pertahanan pada host lab.**

```powershell
Get-Service | Where-Object {$_.Name -match 'CSAgent|SentinelAgent|elasticendpoint|esets|ekrn|MsMpEng|wdsvc|cyserver|sysmon|aswbidsagent'}
fltmc filters
```

Enumerasi callback kernel memerlukan debugging kernel (windbg) atau alat inspeksi driver. Catat setiap kelas callback yang dapat Anda amati; inventaris tersebut menjadi artefak baseline.

**Langkah 2: survei hook user-mode.** Dump bagian `.text` dari `ntdll.dll` di memori dari proses yang membawa DLL yang diinjeksi EDR, bandingkan dengan `C:\Windows\System32\ntdll.dll` di disk, dan perlakukan setiap perbedaan sebagai situs hook. `pe-sieve64.exe /pid <pid> /shellc 3 /modules 3 /dir hooks_dump` mengotomatiskan survei tersebut. Dump menjadi artefaknya; laporan mencantumkan offset hook.

**Langkah 3: pilih kombinasi penanggulangan yang akan dievaluasi.**

| Permukaan telemetri | Kelas penanggulangan yang diuji |
|---|---|
| ntdll inline hooks | indirect syscall dengan resolusi SSN dinamis |
| ETW-TI provider | patch pada awal EtwEventWrite |
| AMSI (PowerShell, .NET) | patch AmsiScanBuffer atau pengalihan HWBP |
| kernel callbacks | spoofing call-stack melalui gadget yang sah |
| Sysmon ProcessCreate | spoofing PPID plus memori tanpa backing |

**Langkah 4: implementasikan dalam test harness.** Implementasi referensi untuk setiap kelas teknik bersifat publik: SysWhispers3 untuk pembuatan stub syscall, tulisan Hell's Gate dan Halo's Gate untuk resolusi SSN dinamis, Ekko untuk obfuscation memori saat sleep. Cantumkan referensi persis yang digunakan, dan jangan pernah tempelkan kode yang belum diperiksa ke host lab.

**Langkah 5: verifikasi di lab terisolasi.** Jalankan uji coba EDR target (Defender adalah baseline default) dengan Sysmon di VM terisolasi, jalankan harness, dan catat setiap sumber alert yang terpicu: AMSI, ETW-TI, event Sysmon 1/7/8/10, konsol EDR. Hasil negatif tetap merupakan hasil; telemetri yang menangkap teknik tersebut harus dicantumkan dalam laporan.

**Langkah 6: tulis evaluasi.** Petakan setiap deteksi yang teramati ke MITRE ATT&CK (T1562.001, T1562.006, T1055, T1027) dan serahkan daftar celah deteksi kepada pemilik engagement.

## Alat

| Alat | Penggunaan | Instalasi |
|---|---|---|
| pe-sieve | survei hook dan injeksi di memori | github.com/hasherezade/pe-sieve |
| SysWhispers3 | pembuatan stub syscall | git clone dan python |
| API Monitor | observasi API dinamis | unduhan manual |
| windbg dan IDA atau Ghidra | analisis statis DLL dan driver EDR | manual |
| Sysmon | baseline telemetri lab | unduhan resmi |

Verifikasi ketersediaan di lingkungan lab sebelum menjanjikan suatu langkah, dan laporkan celah daripada mengimprovisasi unduhan dari sumber yang belum terverifikasi.

## Pemeriksaan mandiri penyelesaian

- [ ] setiap teknik yang dijalankan di lab memiliki observasi yang tercatat (alert terpicu atau tidak) dengan sumber telemetri yang disebutkan.
- [ ] laporan hanya berisi placeholder saja, tidak pernah berisi hostname atau IP asli.
- [ ] tidak ada yang dieksekusi di luar VM lab yang berizin.
