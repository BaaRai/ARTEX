# Hardening: persetujuan operator untuk kode pihak ketiga

Aturan intercept opt-in yang menahan agent dan meminta operator sebelum
agent **mengambil** kode pihak ketiga (unduhan dari host kode/eksploitasi,
`git clone`, instalasi package, dan konten remote yang langsung dialirkan
ke shell), ditambah skill `third-party-code-review` yang menginstruksikan
agent untuk melakukan hash, memeriksa blocklist, membaca, dan meringkas
kode sebelum menjalankannya.

Aturan ini **tidak** dimasukkan secara bawaan oleh aplikasi; tidak ada
perubahan sampai Anda menerapkannya. Kode yang ditulis sendiri oleh agent
tidak dibatasi, hanya titik ketika kode tidak tepercaya masuk.

Terapkan (idempotent; memulai ulang service `artex` agar interceptor memuat
ulang cache aturannya):

    ./hardening/apply-intercept-rules.sh

Permintaan muncul di Intercept → pending di console. Jika tidak ada
keputusan dalam 30 menit, permintaan ditolak (agent menerima penolakan
tersebut dan mengambil jalur lain). Ubah timeout atau action di console
atau di `intercept-rules.sql`.

## Yang termasuk dan yang tidak termasuk

- **Prioritas.** Aturan ini berada pada prioritas 70-72, **di bawah** deny
  destruktif bawaan (80/90/100). `intercept.Match` mengembalikan aturan
  pertama dalam urutan prioritas DESC, sehingga perintah yang juga
  destruktif (mis. `pip install x && curl -X DELETE ...`) tetap mengenai
  deny DELETE bawaan terlebih dahulu dan tidak diturunkan menjadi
  persetujuan.
- **Tripwire, bukan boundary.** Regex mencocokkan JSON `tool_input` mentah
  secara best effort. Regex ini memiliki bypass dan false positive, seperti
  yang tercantum di `skills/third-party-code-review/SKILL.md`. Kontrol
  sebenarnya adalah keputusan manusia atas hal yang tertangkap oleh regex;
  skill inilah yang membuat agent berperilaku saat regex tidak menangkapnya.
- **Satu aturan yang ditegakkan.** Membaca `/app/keys/*`,
  `/proc/<pid>/environ`, atau DSN adalah `deny` (bukan persetujuan).
  Blocklist SHA-256 dan sisanya merupakan disiplin agent.
- **Mode target-only.** Jika run menggunakan mode tool target-only, hanya
  aturan bawaan yang diperiksa, sedangkan aturan ini tidak. Skill tetap
  mengikat agent.

## Tes

`hardening/rulecheck_test.go` mengurai aturan `[hardening]` langsung dari
`intercept-rules.sql`, menjalankannya melalui `intercept.Match` (Go RE2),
dan memastikan kecocokan positif, bypass yang sudah ditutup, bypass terbuka
yang sudah didokumentasikan dan false positive, serta urutan prioritas di
bawah deny destruktif bawaan:

    go test -v ./hardening
