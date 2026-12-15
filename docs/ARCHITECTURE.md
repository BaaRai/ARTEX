# Arsitektur ARTEX (pendamping level kode)

Bagian [Arsitektur](https://github.com/BaaRai/ARTEX#architecture) di README memuat
diagram komponen dan gambaran umum 10,000-foot. Dokumen ini mencatat peta level kode,
alur eksekusi, dan batas kepercayaan yang mudah terlewat saat membaca
package secara terpisah.

## 1. Dua graf

ARTEX menjaga dua graf yang terhubung, keduanya di PostgreSQL (`db/schema.sql`):

| Graf | Fungsi | Tabel utama | Kode |
| --- | --- | --- | --- |
| **Graf aset** | *Apa yang ada?* | `companies`, `company_scope`, `assets`, `task_scope` | `db/assets.go`, `db/companies.go`, `db/company_scope.go`, `db/task_assets.go` |
| **Graf eksplorasi** | *Apa saja yang dicoba, hasilnya apa, dan alasannya apa?* | `explorations`, `exploration_nodes`, `activity`, `intent_*`, `coverage_*` | `db/exploration.go`, `db/coverage_ledger.go`, `db/finding_assets.go` |

Anchor mengikat finding ke aset yang membenarkannya (`db/finding_assets.go`). Snapshot traffic
diarsipkan secara terpisah dan dirujuk dari finding
(`db/finding_traffic.go`, `db/finding_traffic_archive.go`, `traffic/archive.go`).

`db.Open` mengeksekusi `schema.sql` yang idempotent pada setiap startup, lalu menerapkan
migration bernomor yang tertunda dari `db/migrations/*.sql`, mencatat nama + SHA-256 di
`schema_migrations`. Migration yang telah dipublikasikan tidak pernah diubah; perbaiki ke depan dengan migration baru.

## 2. Peta package

| Package | Tanggung jawab | Catatan |
| --- | --- | --- |
| `cmd/artex` | Titik masuk proses | Flag (`-addr`, `-data`, `-proxy`), snapshot konfigurasi startup, penanganan sinyal, graceful drain |
| `config` | Resolve file konfigurasi + env | `Path`, `Load`, `PostgresDSN`, `SkillDir`, `KeyDir`, `Redact`. Env menang atas file |
| `db` | Semua persistensi | `DB`, store independen terhadap `Manager`; kolom secret AES-256-GCM di `secrets.go` |
| `agent` | Peran dan tool LLM | `goals`, `planner`, `worker`, `mainagent`, `retester`; `ToolSet` di `tools.go`; katalog tool di `toolcatalog.go` |
| `server` | HTTP API + orkestrasi | Mux `net/http` (~270 route), `Manager`, `Engine`, autentikasi JWT, SSE broadcaster |
| `traffic` | Recording proxy | Proxy MITM berbasis `go-mitmproxy`, replay, aturan rewrite, body archive |
| `evidence` | Evidence store | Snapshot request/response yang disimpan dan dipakai oleh finding |
| `intercept` | Approval gate | Judge, grammar argv, target gate, pin, risk scoring (hook `PreToolUse`) |
| `guard` | Wiring hook | Mengikat keputusan `intercept` ke hook registry Norma; `NewTargetOnly` untuk planner/mainagent |
| `egress` | Noise governor | Token bucket per-host, jitter, batas konkurensi, backoff 429/503; profil default adalah strict passthrough |
| `llmpool` / `llmrec` | Pool provider / recorder | Rotasi, kesehatan, penggunaan + capture raw wire |
| `mcphttp` | Client MCP | Transport HTTP/SSE untuk MCP server yang dikonfigurasi |
| `notify` | Notifikasi outbound | Email, webhook, Telegram, Slack, Microsoft Teams, Feishu, DingTalk, WeCom dengan masking dan guard SSRF |
| `report` | Deliverable | Rendering Markdown, CSV, dan JSON untuk finding |
| `sidequestion` | Q&A operator | Meminta jawaban manusia di tengah run dan menangguhkan intent sampai dijawab |
| `skills/` | Definisi skill | Satu `SKILL.md` per subdirektori, dimuat dari `SkillDir()` |

Frontend berada di `web/` (Next.js 16, React 19) dan disematkan ke binary Go
lewat `server/webui_embed.go` bila dibangun dengan `-tags embedui`.

## 3. Aliran end-to-end: goal → finding dengan bukti

1. **Pembuatan task.** `server.createTask` → `Manager.CreateTaskWithOptions` menulis
   task, scope, dan seed goal, lalu membuat graf eksplorasi (`db/tasks.go`).
2. **Mulai loop.** `Engine.Run` (`server/engine.go`) memulai planner loop dan N worker
   goroutine di bawah context yang ter-scope per task. Loop tetap ada tanpa LLM yang dikonfigurasi;
   loop idle sampai LLM tersedia.
3. **Dekomposisi.** Peran `goals` menulis goal dan batasan operasi lewat
   `set_goals` / `set_constraints` (`agent/toolcatalog.go`, `agent/tools.go`).
4. **Perencanaan.** `Planner.Plan` (`agent/planner.go`) membaca route, menanyakan graf
   aset, menilai goal, dan menerbitkan intent (`addOneIntent`). Setiap intent adalah
   node eksplorasi, sehingga dapat diaudit seperti aktivitas lain.
5. **Eksekusi.** `Worker.Execute` (`agent/worker.go`) mengklaim intent, menjalankan tool dengan
   guard hook terpasang, dan menulis fakta hasil observasi kembali ke graf eksplorasi.
6. **Tool dan traffic.** Panggilan shell dan HTTP/WebFetch melewati recording proxy
   dan egress governor. HTTP client milik platform memakai `intercept.PinnedDialer`
   dan `intercept.RedirectCheck`, sehingga redirect atau retry langsung diperiksa ulang pada
   saat dial. Bila traffic panggilan melewati proxy, gate memeriksa pin hanya berdasarkan
   nama: proxy yang membuat koneksi outbound, sehingga tidak ada pengikatan IP yang dapat diklaim.
   Keputusan ini diambil per pemeriksaan, tidak pernah disimpan pada pin: koneksi yang dibuka
   platform sendiri (`PinnedDialer`: fingerprint target, enrichment aset, tool http tanpa
   proxy) selalu diarahkan ke alamat yang telah dibandingkan, apa pun proxy yang diatur.
7. **Finding.** `addFinding` (`agent/tools.go`) mencatat severity, class, confidence, dan
   referensi aset; `db/findings.go` melakukan dedup dan menjaga workflow status. Evidence
   dihubungkan ke traffic yang ditangkap (`traffic/evidence.go`, `db/finding_traffic.go`).
8. **Penyelesaian.** `prove_goal` menandai goal terpenuhi; goal terpenuhi terakhir menyelesaikan task.
   `goal_met` sengaja tidak diikat secara default karena melewati proof per-goal.

### Retensi traffic

Exchange yang direkam dapat melebihi kapasitas disk; evidence finding yang terikat tidak dapat. Pengaturan
`traffic_retention_days` (System → Settings, `0` = tetap selamanya, default)
menggerakkan sweep server-side per jam dan
`POST /api/traffic/retention/run` on-demand ("Prune now"). Sweep memanggil
`traffic.DeleteOlderThan(cutoff)` (`server/traffic_retention.go`), yang memakai ulang
penghapusan host-tree bertahap, blob GC, dan reklamasi index incremental dari penghapusan
manual. Snapshot evidence berada di evidence store dan tidak disentuh, sehingga finding
tetap memiliki bukti penerimaan setelah raw capture hilang.

## 4. Kontrol eksekusi

- **Context per task:** pause/cancel/kill melampirkan penyebab bernama lewat
  `context.WithCancelCause` sehingga activity trace mencatat siapa yang memulai stop.
- **Kontrol per intent:** UI dapat pause/cancel satu intent; `steerBox` mengantrekan
  koreksi arah planner yang di-drain oleh hook `PreToolUse` milik worker sebelum tool call berikutnya,
  lalu melakukan re-planning tanpa menghentikan run.
- **Delete barrier:** `Engine.BeginDelete` membuat pemasangan barrier menjadi atomik dengan
  registrasi operasi in-flight; setelah fungsi ini kembali, tidak ada write milik task baru yang
  diterima dan task context dibatalkan begitu writer yang sudah ada selesai drain.
- **Quiet mode:** fingerprint open-goal yang tidak berubah menekan ronde perencanaan
  redundan ketika pekerjaan masih in flight.

## 5. Batas kepercayaan

| Batas | Implementasi |
| --- | --- |
| Output tool → model | Batas untrusted-output Norma: marker bertag nonce di sekitar hasil tool. Aktif secara default; `ARTEX_UNTRUSTED_BOUNDARY=0` menonaktifkannya. Lihat `agent/untrusted_boundary.go` |
| Perintah → host | Aturan allow cocok dengan satu simple command Bash dengan prefix persis: pipeline, redirection, wrapper (`env`, `sudo`, `xargs`, `find -exec`, shell `-c`), substitution, atau expansion tidak mewarisi allow. Aturan deny dan ask juga memeriksa setiap simple command di dalam wrapper, list, dan pipeline. `ArgvPrefixOf` menurunkan prefix yang dapat dibaca manusia |
| URL → network | Target gate + `PinnedDialer` + `RedirectCheck`: keputusan scope dibuat ulang berdasarkan lookup DNS baru pada saat dial, dan client yang dial ke target sendiri hanya terhubung ke alamat yang telah dibandingkan; traffic melalui proxy diperiksa hanya berdasarkan nama |
| Secret → disk/log | `db/secrets.go` menyegel API key, kredensial proxy, MCP env, kredensial task, dan auth header yang ditangkap dengan AES-256-GCM, nonce per value, AAD `table.column`. Kunci JWT berada di `KeyDir()`, tidak pernah di data dir yang dapat dijelajahi. Boot snapshot hanya mencatat `config.Redact(dsn)` |
| Approval → audit | Setiap keputusan mencatat approver, sumber, dan keputusan. Untuk keputusan di panel atau melalui API, approver adalah nama pengguna dari principal request (`requestPrincipal` di `server/principal.go`). Chat bridge mencatat aplikasi chat dan id pengguna di dalamnya. Keputusan Turbo mencatat `turbo` sebagai aktor yang memutuskan dan tanpa approver; riwayat dapat ditanyakan melalui `/api/intercept/history` dan `/api/intercept/history/{id}` (dengan `/execution` untuk detail audit). `/api/tasks/{id}/intercept-rules` mengelola rule, bukan riwayat |

## 6. Keputusan

- **ADR-001: Output tidak terpercaya bertag nonce.** Output tool dibingkai dengan nonce per-run,
  bukan dengan mempercayai model untuk membedakan instruksi dari data.
- **ADR-002: Pin pada saat dial.** Keputusan URL saja tidak cukup: DNS dapat berubah di antara
  hook dan koneksi, sehingga dialer melakukan resolve ulang dan hanya terhubung ke
  alamat yang telah dibandingkan.
- **ADR-003: AES-GCM dengan AAD per kolom.** Nilai yang disegel terikat pada table dan
  column miliknya (dan settings terikat pada key miliknya), sehingga ciphertext tidak dapat dipindahkan ke field lain.

## 7. Referensi lanjutan

- `docs/OPS.md` untuk startup, presedensi konfigurasi, backup, dan rotasi kunci.
- `docs/vulnerability-traffic-evidence.md` untuk cara finding menyimpan bukti penerimaannya.
- `docs/traffic-rewrite-rules.md` untuk rewrite engine.
- `scripts/verify.sh` untuk mereproduksi pemeriksaan CI secara lokal.
