---
name: android-surface
description: "Ekstraksi permukaan statis yang deterministik untuk APK Android dari target yang terotorisasi: komponen manifest (activities, services, receivers, providers), flag exported, intent filter dan deep link, permission, network security config, host/URL/secret yang tertanam dan native library, tanpa menjalankan aplikasi atau menggunakan jaringan. Panggil ketika tugas memiliki artefak APK dan memerlukan enumerasi attack surface atau rencana pengujian Android."
---

# android-surface: ekstraksi permukaan APK offline

`artex-android-surface` adalah helper worker yang deterministik dan offline.
Tool ini membaca satu APK dan menulis dokumen JSON berversi
(`artex.android_surface.v1`). Tool ini tidak pernah mengeksekusi kode paket
dan tidak membuat koneksi jaringan, sehingga berjalan di dalam sandbox
seperti tool lokal lainnya.

```sh
# Run from your current working directory (the worker workspace, e.g. /workspace/i123).
artex-android-surface -o android_surface.json ./app.apk
jq '{app, permissions, components, network_security_config, hosts}' \
  android_surface.json
```

JSON tersebut berisi:

- `app`: package, versionName/versionCode, min/target SDK, debuggable,
  allowBackup, usesCleartextTraffic, testOnly, referensi network security config.
- `permissions`: entri uses-permission.
- `components`: activity, activity-alias, service, receiver, dan provider dengan
  `exported` (deklarasi eksplisit), `exported_effective` (default legacy:
  intent filter membuatnya menjadi exported), `has_intent_filter`, `permission`,
  provider `authorities`/`read_permission`/`write_permission`, dan
  `intent_filters` (`actions`, `categories`, `data` berupa schemes/hosts/ports/paths).
- `network_security_config`: konfigurasi `res/xml/*` yang telah diparse dengan
  flag cleartext base dan per domain, `trust_user_certs` (kepercayaan CA yang
  diinstal pengguna dalam konfigurasi base/domain), `debug_trust_user_certs`
  (kepercayaan CA pengguna di bawah `debug-overrides`, hanya aktif untuk build
  debuggable), dan pin sertifikat. `insecure_config` di-seed ketika base/domain
  mempercayai CA pengguna, atau ketika build debuggable mempercayai CA pengguna
  melalui debug-overrides.
- `urls`, `hosts` (dengan `third_party: true` yang ditandai untuk host
  SDK/analytics/XML yang dikenal dan file yang menyebutkan setiap host),
  `secrets` (pola high-confidence yang dikeluarkan sebagai `preview` teredaksi +
  fingerprint `sha256`, tidak pernah nilai mentah, beserta file sumbernya),
  `native_libs` (path, ukuran, SHA-256), `assets`.
- `apk`: path, SHA-256, ukuran.

## Alur kerja

1. Ambil APK ke direktori kerja saat ini dari sumber yang berada dalam scope,
   lalu buat hash-nya (`sha256sum`) dan jalankan
   `artex-android-surface -o android_surface.json ./app.apk` seperti di atas.
   Pertahankan path relatif terhadap direktori saat ini: sandbox merotasi
   direktori kerja untuk setiap intent dan tool ingest menolak path absolut
   atau `..` di luar direktori tersebut.
2. Panggil `ingest_android_surface` dengan `path: "android_surface.json"`. Ini
   adalah jalur yang disukai: tool ini mendaftarkan aset aplikasi, mendaftarkan
   host non-pihak ketiga hanya ketika host tersebut berada di dalam root
   domain/IP yang dideklarasikan, mencatat setiap SDK pihak ketiga dan host di
   luar scope sebagai fakta `third_party_intel`, dan melakukan seeding kandidat
   frontier dengan vektor masukannya (`activity`, `provider`, `deeplink`,
   `manifest`, `secret:<kind>`, `static:native` ketika `native_libs` tidak
   kosong, `runtime:logging`, `runtime:storage`, `static:crypto`,
   `runtime:webview`, `static:secrets`) dan flag `requires_device`. Sel generik
   tingkat aplikasi memastikan `insecure_logging`, `insecure_storage`,
   `weak_crypto`, `webview`, `native_code` (ketika library `.so` tersedia) dan
   tinjauan hardcoded secret DEX/native tercakup bahkan ketika permukaan statis
   tidak menemukan artefak manifest untuknya; daftar `secrets` yang bersih tidak
   pernah menutup `static:secrets` dengan sendirinya. Tool ini tidak pernah
   menambahkan baris `task_scope`.
   - `ingest_android_surface` hanya perlu dijalankan sekali per APK dalam satu
     tugas. Jika fakta tugas atau sel frontier yang di-seed sudah menunjukkan
     APK ini telah diingest (atau `ingest_android_surface` mengembalikan
     `already_ingested: true`), jangan jalankan ulang `artex-android-surface`
     atau ingest ulang APK yang sama kecuali muncul build APK baru (SHA-256
     berbeda) atau root scope aplikasi baru saja ditambahkan setelah hasil
     `frontier_skipped`.
   - Kandidat frontier hanya di-seed ketika paket aplikasi merupakan root scope
     aplikasi yang dideklarasikan (`task_scope kind=app`, misalnya
     `com.example.app`; scope aplikasi hanya untuk coverage dan tidak memberikan
     egress jaringan) dan tugas berada dalam mode coverage. Jika tool
     mengembalikan `frontier_skipped`, minta planner atau operator untuk
     mendeklarasikan scope aplikasi; jangan deklarasikan sendiri untuk setiap
     host dan jangan pernah mendeklarasikan paket pihak ketiga.
   - Jika Anda melakukan ingest secara manual, ikuti aturan yang sama:
     kandidat host bukan scope, host SDK pihak ketiga hanya merupakan intel,
     dan jangan pernah memanggil `add_task_scope` untuk setiap host dalam JSON.
3. Kirim intent untuk sel yang di-seed dan catat hasilnya dengan
   `record_coverage`, dengan menggunakan kembali `surface`, `risk_area`,
   `vector`, dan `actor` hasil seed secara persis dari blok frontier coverage
   yang di-seed secara verbatim, bukan mengarang varian surface atau actor
   khusus (sel komponen exported/deep link/provider secara default menggunakan
   `app:external`). Intent filter yang nilai `exported_effective`-nya adalah
   true tanpa flag `exported` eksplisit sangat layak diperiksa terutama pada
   build Android 12+.
4. Gunakan skill `rea` (atau tool statis lain yang tersedia) untuk
   mendekompilasi kelas di balik komponen yang menarik; gunakan JSON ini untuk
   memilih apa yang perlu didekompilasi daripada membaca seluruh APK.
5. Permukaan ini bersifat statis saja. Sel `deeplink` dan `provider_access`
   memerlukan perangkat: jangan tandai telah diuji tanpa bukti perangkat.
   Apa pun yang membutuhkan perangkat aktif atau emulator (pengiriman intent
   runtime, akses provider, perilaku WebView, storage/crypto, deteksi root atau
   emulator, bypass TLS pinning) merupakan arahan yang memerlukan perangkat.

## Keamanan dan bukti

- Jangan tempel nilai secret ke dalam catatan, temuan, atau chat; sebagai
  gantinya rujuk file `secrets[].sources` dan evidence yang dipertukarkan, dan
  laporkan secret sebagai temuan hanya ketika secret tersebut berada dalam
  scope dan dapat dilaporkan.
- File JSON tetap berada di direktori kerja saat ini; baca field yang Anda
  perlukan dengan `jq` daripada mencetak seluruh dokumen ke dalam konteks.
- Jalankan tool hanya pada APK dari scope engagement yang terotorisasi.
