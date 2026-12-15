# Tinjauan laporan sebelum pengiriman

Loop validasi pengiriman: tinjau laporan kerentanan terhadap aturan kelayakan
program sebelum dikirim, perbaiki celah yang ditemukan, tinjau ulang, dan kirim
hanya bila berstatus SUBMIT-READY. Loop ini memeriksa secara lokal apa yang akan
ditemukan triage program nanti, saat perbaikannya masih tanpa biaya.

Menggunakan disiplin pengukuran yang sama seperti benchmark harness: reviewer
adalah LLM independen yang harus lulus falsification battery sebelum boleh
menilai (laporan yang jelas layak harus lulus, laporan yang jelas di luar scope
harus gagal), reviewer menolak meninjau laporan yang ditulis oleh modelnya
sendiri, dan setiap verdict mencantumkan aturan yang diterapkan beserta
perbaikan konkret.

## Loop

```
finding + report
      |
      v
review.py --report report.md --rules rules/<program>.json
      |
  SUBMIT-READY? --no--> fix the cited gaps --> re-run
      |
     yes
      v
   submit
```

Kode keluar: `0` siap dikirim, `2` ditemukan celah, `3` reviewer tidak
tepercaya (battery gagal atau terjadi error konfigurasi).

## Pemeriksaan

| Pemeriksaan | Aturan yang diterapkan |
|---|---|
| eligibility | kelas termasuk daftar yang diterima dalam rules dan tidak termasuk daftar yang ditolak (keduanya dikutip) |
| poc_remote | reproduksi dilakukan attacker remote melalui HTTP, bukan akses server-side |
| reproduction | pihak ketiga dapat mengikutinya; request selesai; expected vs actual dinyatakan |
| impact_measured | dikuantifikasi dengan denominator atau outcome yang didemonstrasikan, bukan sekadar kata sifat |
| consolidation | satu finding per laporan; finding sejenis digabungkan |
| version_current | komponen + versi persis + versi terbaru pada saat itu disebutkan |
| ban_risk | tidak ada klaim yang belum diuji yang disajikan sebagai terverifikasi |

## Penggunaan

```bash
REVIEW_API=https://api.example.com REVIEW_API_KEY=... REVIEW_MODEL=<reviewer> \
python3 review.py --report my-finding.md --rules rules/strict-vdp.json \
    --subject-model <model that wrote the report>
```

`--subject-model` ada agar model tidak pernah meninjau tulisannya sendiri
(gunakan `--allow-self-review` bila ingin mengabaikannya secara sadar).
Verdict disimpan di samping laporan sebagai `<report>.review.json` berisi
setiap pemeriksaan, aturan yang diterapkan, alasan, dan perbaikan yang
disarankan.

## File rules

`rules/strict-vdp.json` adalah default: bentuk kebijakan disclosure yang
ketat (kelas yang diterima dengan syarat chaining, kelas yang ditolak,
persyaratan format, catatan risiko). Salin file ini untuk setiap program dan
tempelkan kriteria persis yang diterbitkan program tersebut. Reviewer hanya
menilai berdasarkan isi file, jadi kesesuaian terhadap kebijakan yang
sebenarnya menjadi tanggung jawab file, bukan reviewer.

## Batasan

Reviewer berupa LLM dan bisa salah menilai. Setiap verdict menyertakan alasan
dan teks aturan yang berlaku, jadi periksa dulu sebelum memercayai hasil pass.
Satu pass hanya satu pendapat. Untuk pengiriman berisiko tinggi, jalankan
ulang setelah setiap perubahan (loop ini murah, penolakan mahal).
