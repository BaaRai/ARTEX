# Paket knowledge

Paket taksonomi keamanan kecil dengan versi yang tertanam di binary ARTEX. Paket ini memberi planner dan worker identifier yang stabil untuk menyusun rencana dan mengutipnya di temuan dan fakta:

- **attack**: teknik MITRE ATT&CK Enterprise (706 entri).
- **wstg**: pengujian OWASP Web Security Testing Guide (133 entri).
- **cwe**: kelemahan MITRE Common Weakness Enumeration (956 entri).

Setiap entri berisi id, nama, kategori (taktik, kategori WSTG, atau abstraksi CWE), deskripsi singkat yang dibatasi oleh skrip build, flag `truncated` bila deskripsi dipotong, dan URL kanonis.

## Sumber dan lisensi

File data dihasilkan dari sumber resmi dan tetap memakai lisensi masing-masing. File data tidak tercakup oleh lisensi AGPL-3.0 repositori.

| sumber | lisensi | sumber |
|---|---|---|
| attack | MITRE ATT&CK Terms of Use | https://github.com/mitre-attack/attack-stix-data |
| wstg | CC-BY-SA-4.0 | https://github.com/OWASP/wstg |
| cwe | MITRE CWE Terms of Use | https://cwe.mitre.org/data/csv/1000.csv |

Lihat [NOTICE](NOTICE) dan [licenses/](licenses/) untuk atribusi dan teks lisensi. Deskripsi WSTG dipersingkat; ID, nama, dan referensi tidak berubah.

## File

- `data/attack.json`, `data/wstg.json`, `data/cwe.json`: entri yang tertanam.
- `data/sources.json`: URL sumber, lisensi, tanggal pengambilan, SHA-256 sumber, dan jumlah entri untuk setiap file.
- `licenses/`: teks lisensi.
- `../scripts/knowledge/build.py`: generator.

## Membangun ulang

```sh
python3 scripts/knowledge/build.py
```

Skrip mengunduh sumber resmi, menulis ulang ketiga file JSON dan `sources.json`, lalu memperbarui file lisensi. Data yang dihasilkan di-commit agar binary tidak membutuhkan jaringan saat runtime. Tinjau diff sebelum commit: hasilnya versi paket baru.

## Cara penggunaan

Tool `knowledge_lookup` bersifat read-only dan tersedia untuk planner dan worker. Tool ini menerima `source`, `query` (id seperti `T1190`, `WSTG-ATHN-01`, `CWE-79`, atau kata kunci), dan `limit` opsional (default 5, maks 20), lalu mengembalikan entri yang cocok. Tool membaca paket yang tertanam, bukan jaringan.

## Yang tidak termasuk

- Bukan korpus pelatihan, bukan dataset fine-tuning, bukan dump RAG.
- Tanpa kode exploit, tanpa writeup lab hasil scraping, tanpa materi khusus vendor.
- Bukan tempat untuk feed dinamis (CISA KEV, NVD, OSV). Feed tersebut berubah setiap hari dan termasuk lapisan fetch-at-runtime, bukan paket yang di-commit.
- Deskripsi dibatasi untuk output tool; buka URL entri untuk teks lengkap.
