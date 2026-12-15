# Menjalankan pengujian Playwright

Untuk menjalankan pengujian Playwright, gunakan perintah `npx playwright test`, atau skrip package manager. Untuk menghindari membuka laporan HTML interaktif, gunakan variabel lingkungan `PLAYWRIGHT_HTML_OPEN=never`.

```bash
# Run all tests
PLAYWRIGHT_HTML_OPEN=never npx playwright test

# Run all tests through a custom npm script
PLAYWRIGHT_HTML_OPEN=never npm run special-test-command
```

# Debug pengujian Playwright

Untuk melakukan debug pada pengujian Playwright yang gagal, jalankan pengujian dengan opsi `--debug=cli`. Perintah ini akan menjeda pengujian di awal dan mencetak instruksi debug.

**PENTING**: jalankan perintah di latar belakang dan periksa output hingga "Debugging Instructions" tercetak. Pastikan untuk menghentikan perintah setelah selesai.

Setelah instruksi yang berisi nama sesi tercetak, gunakan `playwright-cli` untuk melampirkan sesi dan menjelajahi halaman.

```bash
# Run the test
PLAYWRIGHT_HTML_OPEN=never npx playwright test --debug=cli
# ...
# ... debugging instructions for "tw-abcdef" session ...
# ...

# Attach to the test
playwright-cli attach tw-abcdef
```

Biarkan pengujian tetap berjalan di latar belakang saat Anda menjelajahi dan mencari perbaikan.
Pengujian dijeda di awal, jadi lakukan step over atau jeda pada lokasi tertentu
di mana masalah paling mungkin terjadi.

Setiap tindakan yang Anda lakukan dengan `playwright-cli` menghasilkan kode Playwright TypeScript yang sesuai.
Kode ini muncul di output dan dapat disalin langsung ke pengujian. Sebagian besar waktu, locator atau expectation tertentu yang perlu diperbarui, tetapi bisa juga merupakan bug pada aplikasi. Gunakan penilaian Anda sendiri.

Setelah memperbaiki pengujian, hentikan proses pengujian di latar belakang. Jalankan ulang untuk memeriksa bahwa pengujian lolos.
