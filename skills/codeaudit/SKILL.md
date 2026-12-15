---
name: codeaudit
description: "Gunakan skill ini ketika tugas adalah audit white-box atas source code yang disediakan atau diambil oleh operator (plugin, aplikasi, repository). Analisis maju yang mengutamakan sudut pandang attacker dari setiap input yang dapat dikendalikan pengguna sampai ke sink berbahaya, verifikasi adversarial, dan PoC dengan dampak terukur."
---

# Audit kode (review source white-box)

Dalam engagement yang berizin, audit source code produksi first-party sebagaimana attacker membacanya: inventariskan setiap input yang dapat dikendalikan pengguna, telusuri masing-masing ke depan sampai sink berbahaya, pertahankan hanya temuan yang lolos gates, dan buktikan masing-masing dengan PoC dan dampak terukur. Skill ini adalah counterpart audit source untuk live testing; gates kualitas temuan yang berlaku dan adversarial gate di system prompt Anda berlaku sepanjang proses.

## Aturan scope (hanya kode produksi)

Jangan pernah melaporkan temuan pada, dan jangan pernah menelusuri melalui: kode pengujian, skrip build dan packaging, kode vendored atau pihak ketiga, kode yang dihasilkan, dokumentasi. Jika aliran data melewati kode vendored, catat batas dependensi dan fokus pada caller first-party.

**Pengecualian**: konfigurasi infrastruktur yang relevan dengan keamanan dan tersimpan di repository memang masuk scope ketika konfigurasi tersebut memengaruhi asumsi keamanan aplikasi (directive reverse proxy dan nginx, pengaturan trust proxy, header forwarding, TLS termination, kebijakan CORS). Direktif yang mengubah nilai yang biasanya trusted menjadi dapat dikendalikan attacker adalah kerentanan yang sudah terdeploy, bukan catatan operasional.

## Fase 1: inventaris input dan partisi

Inventariskan **setiap** input yang dapat dikendalikan pengguna: route HTTP dan parameternya, header, cookie, body request, method REST dan RPC, consumer queue dan event, argumen CLI, nilai konfigurasi dan environment yang dibaca pada waktu request, unggahan file, endpoint import dan export, webhook dan callback, scheduled job dengan input yang dipengaruhi dari luar. Untuk setiap entry point, catat file:line handlernya.

Partisi codebase yang besar berdasarkan modul atau subgraph dan buru setiap partisi secara terpisah, tetapi bangun dulu **katalog shared defense**: middleware, wrapper auth, sanitizer, base class ORM, validator framework. Setiap trace agent hanya melihat partisinya sendiri; verifikasi Fase 2 selalu mencari shared defense ini di seluruh codebase.

Tulis inventaris ke work dir sebagai artifact. Setiap input harus berakhir di akhir audit dengan disposition yang eksplisit (tertelusur ke sink, diuji dan aman, dieliminasi dengan bukti). Kandidat adalah hipotesis, bukan temuan; inventaris adalah artifact kelengkapan yang membuktikan tidak ada yang terbuang diam-diam.

## Fase 2: pencarian maju, per kelas kerentanan

Untuk setiap input, telusur **maju** (entry point sampai sink), satu kelas kerentanan pada satu waktu (injeksi, navigasi dan XSS, business logic dan authorization, operasi file, deserialization, kriptografi, SSRF). Urutan tool-first per input:

1. Baca handler entry point; daftarkan setiap penggunaan variabel input (assignment, argumen, interpolasi, concatenation).
2. Telusur maju fungsi demi fungsi sampai sink, sanitizer, atau batas codebase.
   - **Jangan berhenti di batas abstraksi**: router, dispatcher, middleware chain, data fetcher, pemilih strategy, atau callback adalah percabangan menjadi beberapa trace, dan masing-masing ditelusur sampai selesai.
   - **Audit semua parameter di setiap call site outbound** (HTTP client, query DB, message publish): bukan hanya input yang ditelusur. Parameter scoping yang tervalidasi (tenant, user, account id) yang disubstitusikan, dibuang, diberi nilai default, atau digantikan wildcard ("~", "*", -1, "all") antara validasi dan call adalah kandidat authorization bypass, severity tinggi.
   - **Habiskan semua jalur**: input yang digunakan di tiga tempat berarti tiga trace; jalur yang aman tidak pernah membersihkan jalur lainnya.
   - **Guard early-return**: guard hanya melindungi apa yang benar-benar divalidasi; "not null" tidak melindungi apa pun terhadap injeksi. Verifikasi bahwa pengecekan cocok dengan konteks sink.
   - **Telusur melewati store**: input yang ditulis ke DB, cache, atau queue berlanjut ke mana pun reader mengonsumsinya.
   - **Telusur melewati response**: ketika input mengendalikan scheme, host, atau port dari request outbound, response body dipengaruhi attacker (DOM XSS, open redirect downstream); ketika input memilih resource, inventariskan field response mapper untuk data sensitif yang mencapai caller (kandidat CWE-200).
   - **Pencarian caller transitif pada setiap kandidat sink**: grep semua caller dari sink, lalu caller dari caller tersebut, sampai entry point atau habis; setiap jalur produksi tambahan adalah potensi temuan tambahan.
3. Baca source sink yang sebenarnya sebelum mengonfirmasi apa pun; output pencarian membantu navigasi, pembacaan source yang menentukan.

## Gates (kandidat harus lulus ketiganya)

1. **Reachable** di produksi (registrasi route bukan reachability; guard khusus dev di source handler sendiri menghilangkan reachability).
2. Data yang **dikendalikan attacker** mencapai sink (nilai yang hanya ditulis server bukan attacker-controlled, kecuali semua jalur penulisannya dipengaruhi attacker).
3. **Capability baru** bagi attacker (privilege yang tidak mereka miliki, data pengguna lain, eksekusi kode, atau perubahan state di luar hak mereka).

Kandidat yang gagal di salah satu gate adalah catatan hardening, bukan temuan. Prosa komentar dan penamaan ("by design", "sanitized downstream", "internal only") tidak memenuhi gate mana pun; hanya kode yang dibaca yang memenuhi. Sanitizer yang scope-nya tidak cocok dengan konteks sink (HTML encoder yang menjaga URL, URL-encoding yang menjaga SQL) adalah temuan itu sendiri.

## Verifikasi (di luar adversarial gate yang berlaku)

- Cari **seluruh** codebase untuk shared defense yang tidak terlihat oleh pencarian per partisi, dan verifikasi bahwa setiap defense benar-benar memblokir serangan dengan membacanya.
- Eliminasi menyebutkan file:line dari defense, constraint tipe, atau asal non-attacker yang mematikannya. Tanpa sitasi, tidak ada eliminasi.
- Jangan menggabungkan kandidat: entry point, parameter, atau level privilege attacker yang berbeda adalah temuan terpisah bahkan dalam satu rantai.
- Sink hanya bersih ketika **semua** call site-nya diperiksa; properti hanya dikendalikan server ketika **semua** writer-nya dikendalikan server.

## PoC dan dampak terukur

Utamakan mengeksekusi PoC terhadap instance komponen yang nyata: deploy secara lokal (compose di work dir, instance lab, instalasi CMS lokal untuk plugin) dan tunjukkan tujuan attacker tercapai end to end. Yang tereksekusi mengalahkan yang statis.

Ketika eksekusi benar-benar tidak mungkin, PoC trace statis harus memuat: nilai input attacker yang konkret di entry, file:line di setiap langkah propagasi, nilai berbahaya literal yang mencapai sink, dan dampak konkret. Labeli sebagai proof basis static-analysis-unexecuted dan tandai temuan sebagai potential, bukan confirmed.

Kedua kasus membawa dampak terukur beserta denominatornya, sesuai gates yang berlaku.

## Sapuan dan pemeriksaan silang jumlah

Untuk setiap root cause yang terkonfirmasi, grep seluruh codebase untuk pola yang sama; setiap instance mendapat disposition sendiri (terkonfirmasi sebagai temuannya sendiri, atau tereliminasi dengan bukti yang dikutip). Sebelum menulis ringkasan akhir, periksa silang: setiap kandidat dari Fase 2 muncul tepat satu kali sebagai terkonfirmasi, tereliminasi, atau diturunkan; setiap temuan terkonfirmasi dengan PoC yang lolos menjadi report_finding tersendiri. Item yang terbuang diam-diam adalah kegagalan audit.

## Pencatatan

- Inventaris, disposition, dan tabel sapuan tercatat sebagai artifact di work dir tugas; kesimpulan kunci menjadi fakta agar intent berikutnya mewarisinya.
- Temuan terkonfirmasi masuk melalui report_finding, masing-masing dengan PoC, dampak terukur, dan proof basisnya.
- Nol temuan terkonfirmasi adalah hasil yang valid: sampaikan coverage statement (kelas mana yang diburu, dengan metode apa, di seluruh permukaan apa, dengan hasil apa).

---

Metodologi diadaptasi dari VulnHunter (Capital One, Apache-2.0, fork yang dikelola Neal Bridges) dan bug-bounty-hunting-prompts (MIT).
