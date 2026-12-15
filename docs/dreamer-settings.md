# Pengaturan tugas Dreamer

Dreamer nonaktif secara default. Membuka tab hanya membaca pengaturan saat ini.
Menyimpan switch yang aktif memungkinkan Dreamer menambah fakta yang belum
terverifikasi atau membuka intent tanpa persetujuan tambahan. Hal ini dapat
memengaruhi langkah selanjutnya. Menonaktifkan Dreamer mempertahankan record
yang sudah ada. Detail graph memberi label fakta Dreamer sebagai belum
terverifikasi dan mempertahankan state asli di raw data.

Reload menyegarkan pengaturan, percobaan harian, total token, dan penyelesaian
terakhir. Save mengirim revisi terakhir yang diketahui ke `PUT /api/tasks/{id}/dreamer/settings`
(#1307). Konflik memuat ulang nilai saat ini untuk ditinjau. Error save lain
memicu satu kali pembacaan untuk memeriksa respons yang hilang. Pembacaan yang
gagal menonaktifkan pengeditan sampai reload dilakukan. Mengganti tugas
membatalkan request yang masih tertunda.

Jalankan `web/scripts/dreamer-settings-browser.py` terhadap static build di
`ARTEX_TEST_URL` untuk memeriksa kontrol dan label graph dengan fixture API.
