---
name: rea
description: "Merekayasa balik biner dan paket aplikasi (ELF, PE, Mach-O, APK, IPA, HAP, WASM, kontainer ZIP/JAR, bundel JavaScript) melalui server MCP rea yang berjalan di host. Gunakan saat tugas memerlukan analisis statis terhadap target yang terkompilasi atau terpaket, seperti rahasia tertanam, endpoint hardcoded, peninjauan pustaka native, ekstraksi string dan konstanta, struktur kode managed, atau deobfuskasi."
mcps: rea
---

# rea: rekayasa balik biner dan paket aplikasi

Server MCP rea berjalan di mesin host, bukan di dalam kontainer ini. Alatnya bernama `mcp__rea__<tool>`. Setelah skill ini dimuat, namanya muncul sebagai alat yang ditunda: ambil skema setiap alat dengan SearchExtraTools (misalnya `select:mcp__rea__open_binary`, atau kata kunci seperti `rea strings`), lalu panggil dengan ExecuteExtraTool. Gunakan alat yang langsung menjawab pertanyaan; jangan enumerasi seluruh katalog.

## 1. Jalur file: tampilan kontainer vs tampilan host

rea membuka file di sistem file HOST, bukan di dalam kontainer. Hanya file di bawah direktori data yang dipasang sebagai bind mount yang terlihat di kedua sisi; awalan host yang tepat bergantung pada deployment (periksa file compose, atau tanyakan kepada operator melalui obrolan tugas bila tidak diketahui).

Aturan:
- Simpan atau unduh setiap file target di dalam direktori run Anda, dengan jalur relatif seperti `rea/` (direktori kerja Anda adalah direktori run, dan letaknya berada di bawah direktori data bind mount, sehingga kedua sisi dapat melihatnya). Jangan simpan ke jalur absolut di luar direktori run: alat Write akan menolaknya. File di tempat lain dalam kontainer tidak terlihat oleh rea.
- Selalu sertakan jalur sisi host dalam parameter alat rea: ambil jalur absolut kontainer dari direktori tersebut (`pwd` di dalam direktori run, ditambah `rea/`) dan ganti awalan direktori data kontainer dengan awalan host dari mount yang sama. Jika open_binary melaporkan jalur tidak ditemukan, Anda telah mengirimkan jalur kontainer: coba lagi dengan padanan sisi host dari mount yang sama.
- Pastikan file ada di sisi Anda (ls) sebelum membukanya dengan rea.

## 2. Siklus hidup sesi

1. `open_binary` dengan `path` (jalur host). Untuk biner native (ELF, PE, Mach-O) atur `provider_id: "ghidra"`; jika error mencantumkan id provider kandidat, coba lagi dengan salah satunya. Paket dan bundel (APK, IPA, HAP, zip, JAR, wasm, JavaScript) tidak memerlukan provider.
2. Jalankan alat analisis (`search_strings`, `list_strings`, `search_procedures`, `inspect_native_*`, `project_managed_application_graph`, alat graf khusus family, ...). Hasilnya berupa objek Evidence: objek tersebut memuat id evidence, hasil yang dinormalisasi, dan bagian limitations. Catat hal yang relevan dengan tugas sebagai fakta di knowledge graph dan kutip id evidence dalam temuan.
3. `close_binary` setelah selesai. Satu target terbuka per sesi; tutup sebelum membuka target lain. Jangan pernah biarkan biner tetap terbuka pada akhir run.

## 3. Kegunaannya (hanya target yang diizinkan)

- Artefak sisi klien yang diambil dari target dalam cakupan: aplikasi mobile (APK, IPA, HAP), biner desktop, arsip aplikasi Electron, bundel JavaScript yang diobfuskasi, modul wasm.
- Rahasia tertanam dan konfigurasi: kunci API, token, endpoint, flag debug, akun pengujian (`search_strings` dengan pola seperti `key`, `token`, `secret`, `password`, `http`, blob base64).
- Fingerprinting: sha256 dan inventaris komponen mengidentifikasi build yang tepat dan pustaka pihak ketiga di dalamnya.
- Penelaahan mendalam: string dan konstanta, import dan export, prosedur, graf tipe managed, penggunaan API native.

## 4. Catatan praktis

- Utamakan kueri terbatas (satu pola string, satu prosedur) daripada penelaahan mendalam seluruh biner; beberapa analisis memerlukan waktu menit. Jika server dikonfigurasi dengan timeout permintaan yang pendek, sesuaikan anggaran waktu Anda.
- Hasil yang besar dipotong sampai batas output sesi dengan spill ke disk; persempit kueri daripada melakukan paging melalui output yang sangat besar.
- Jika panggilan gagal dengan `capability_unavailable`, baca pesannya: pesan tersebut biasanya mencantumkan id provider kandidat yang tepat atau perbaikan yang perlu diterapkan.
- rea hanya membaca file; rea tidak pernah mengeksekusi target.
- rea tidak dapat melihat jalur yang hanya ada di kontainer; jangan coba membuka file di luar mount data bersama.
