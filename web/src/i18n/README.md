# Lokalisasi UI

[Deutsch](README.de.md)

Teks sumber Bahasa Inggris adalah kunci terjemahan. `t(key, vars)` dipakai
bersama oleh komponen React, konstanta modul, toast, dan helper non-React;
kunci yang hilang akan memakai cadangan Bahasa Inggris. Saat menambahkan
terjemahan, jaga kunci, placeholder `{name}`, tag format HTML, aksi template
Go, dan contoh perintah/API literal apa adanya.

Locale yang terdaftar adalah Inggris (`en`), Turki (`tr`), Prancis (`fr`),
Portugis Brasil (`pt-BR`), Tionghoa Sederhana (`zh-CN`), Tionghoa Tradisional
(Taiwan, `zh-TW`), dan Vietnam (`vi`). Kontrol bahasa di Preferensi menampilkan
`LOCALES` secara langsung. Preferensi browser `artex.locale` yang tersimpan
diutamakan daripada deteksi bahasa browser; jika tidak ada, tag bahasa yang
persis sama akan dicocokkan terlebih dahulu, lalu bahasa dasarnya. Tag Tionghoa
dengan aksara Tradisional atau locale Taiwan, Hong Kong, atau Makau memakai
`zh-TW`; tag Tionghoa lainnya memakai `zh-CN`. Ekspor statis dan bahasa yang
tidak didukung tetap memakai default Inggris. Penggantian bahasa menyimpan
preferensi dan memuat ulang halaman, mengikuti desain tingkat modul yang
sudah ada.

Untuk menambahkan locale, tambahkan `locales/<code>.json` dan daftarkan di
`Locale`, `LOCALES`, `DICTIONARIES`, dan `INTL_LOCALES` di `index.ts`.
Pemformatan tanggal/angka memakai `intlLocale`, dan atribut HTML `lang`
mengikuti locale yang dipilih.

Jalankan `npm run test:i18n` dan `npm run build:static` dari `web/`. Pemeriksa
kamus mencakup semua locale, memeriksa lokasi pemanggilan literal, mewajibkan
kunci yang cocok termasuk entri dinamis, dan memvalidasi placeholder. Tes
runtime menguji deteksi bahasa, persistensi, cadangan Bahasa Inggris, dan
lookup yang aman terhadap prototype.

Kamus Tionghoa Sederhana awal menggunakan kembali redaksi Tionghoa dari induk
commit `e233c02` pada repositori ini (migrasi terjemahan Bahasa Inggris), dengan
terjemahan tambahan untuk fungsionalitas saat ini dan terminologi UI yang
dinormalisasi. Ini hanya melokalisasi teks antarmuka; data backend, konten
pengguna, respons model, identifier protokol, dan output tool tidak ditulis
ulang.

Kamus Vietnam diterjemahkan dari kunci sumber Bahasa Inggris oleh penutur asli
Bahasa Vietnam, dengan terminologi yang dinormalisasi ke istilah yang
digunakan praktisi keamanan Vietnam. Ruang lingkupnya sama, hanya untuk
antarmuka.
