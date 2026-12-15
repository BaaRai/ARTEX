# Tinjauan PR berbasis AI: analisis REA dan rencana integrasi ARTEX

Status: riset + desain. Tidak ada kode sumber, prompt, atau aset proprietari dari produk referensi yang direproduksi di sini. Analisis ini didasarkan pada bundle klien publik yang diamati dengan REA, UI terautentikasi dari organisasi uji coba, serta dokumentasi publik dan halaman pemasaran vendor. Nama field dan enum di bawah ini berasal dari skema klien yang dihasilkan dan merupakan bukti model wire/data, bukan salinan kode server.

Tanggal: 2026-10-22
Target: aplikasi web referensi
Tooling: REA 6.7.0 (`analyze-web-bundle`, `analyze-javascript-application`, `capture-web-screenshot`, `list-browser-targets`), Chrome 155 over CDP, dokumentasi publik vendor.

## 1. Ringkasan

Pemeriksaan PR referensi terdiri dari pipeline dengan tahap-tahap berikut, bukan satu prompt tunggal "LLM meninjau diff":

1. **Pemindaian PR yang dipicu webhook dan dijaga kebijakan:** berjalan saat PR/MR dibuka atau diperbarui, melewati draft/fork/kontributor luar, membatasi file yang berubah pada 500, dan mematuhi konfigurasi repo dan pengecualian.
2. **Perakitan konteks repo:** pengindeksan repo (simbol, call graph, hitungan token), threat model yang dihasilkan otomatis, dokumen konteks yang diunggah, dan aturan repo.
3. **Penemuan kandidat:** analisis data-flow/taint statis ditambah agen tinjauan LLM; temuan membawa `taint_path`, `affected_code`, `affected_file`, `cwe_id`, dan `owasp_category`.
4. **Validasi:** agen validasi menghasilkan `verified_claims` / `unverified_claims` dan dapat melakukan verifikasi dinamis opsional di sandbox, menghasilkan `dynamic_verdict` dan `dynamic_evidence`.
5. **Dedup + triage:** penanganan duplikat berbasis fingerprint/embedding, `detection_count`, dan status seperti `true_positive`, `false_positive`, `accepted_risk`, `resolved`.
6. **Output GitHub:** komentar PR inline ditambah check run dengan annotations atau output status saja; pemeriksaan gagal hanya bila `fail_on.severity` dikonfigurasi dan temuan terbuka/valid memenuhinya.
7. **Remediasi:** agen memvalidasi exploitabilitas, menulis fix minimal, menjalankan pengujian, menambahkan regression test, dan membuka PR. Retest kemudian menandai fix `verified_fixed` atau `not_fixed`.

Untuk ARTEX, tambahan yang paling bernilai adalah **lapisan eligibilitas/diff PR**, **indeks konteks kode + kandidat taint**, **pass validasi**, **siklus hidup dedup/triage**, dan **publisher check-run**. Grafik pentest otonom dan machinery finding/retest yang ada dapat dipakai ulang alih-alih diduplikasi.

### 1.1 Konteks platform

Homepage publik vendor memasarkan tiga penawaran. Pemeriksaan PR hanya yang pertama; dua lainnya penting karena berbagi model finding, triage, dan verifikasi.

| Area | Penawaran | Informasi publiknya |
| --- | --- | --- |
| Keamanan kode | PR review | Meninjau setiap PR/MR, memvalidasi kerentanan sebelum merge, komentar inline dan pemeriksaan. Dokumen ini merekonstruksinya. |
| Keamanan produk | Whitebox pentest | Menggabungkan konteks repo dengan pengujian aktif terhadap URL target dan instruksi auth; satu retest gratis; penggunaan verifikasi dinamis yang lebih berat. |
| Keamanan organisasi | Continuous red teaming | "Simulate a persistent adversary." Diiklankan sebagai area produk, tetapi tidak ada dokumentasi teknis publik yang menjelaskan penjadwalan, cakupan, agen, atau output. |

Homepage juga memasarkan dua loop lintas produk: auto-triage/autofix untuk memverifikasi temuan dan menyiapkan fix yang telah diuji, dan threat model yang dapat memperbaiki dirinya sendiri berdasarkan umpan balik triage. Keduanya konsisten dengan skema klien dan workflow remediasi di bawah, tetapi internal red teaming tidak dapat diamati dari bukti publik.

## 2. Bukti dan tingkat kepercayaan

| Bukti | Apa yang dibuktikannya |
| --- | --- |
| REA `analyze_web_bundle` pada aplikasi terautentikasi (135 skrip, 64 rute), Evidence `ev_455acd3a8b10796167f2499ac63b1e131a63e48e9696065a8b6633c6f9a47b3b` | Peta rute, inventaris skrip, shell aplikasi terautentikasi, pengaturan dan copy |
| REA `analyze_javascript_application` (127 berkas, 6,877 temuan), Evidence `ev_f0d14c017237436a907624c1d8f4db8b7a81ee9309cfa2eb9cead52f6e9dcf9b` | Grafik modul statis dan observasi endpoint/storage |
| Parser/serializer protobuf-es yang dihasilkan di `_nuxt/ba334sRx.js` | Model wire sisi klien lengkap untuk findings, scans, PR checks, fixes, validation, dan repo indexing |
| Dokumentasi publik: `code-review/overview`, `code-review/config`, `code-review/rules`, `code-review/findings-feedback`, `platform/automations/remediation`, `white-box-pentest/overview`, `api-reference/scans/create-scan` | Perilaku pemicu, semantik gating, batas tinjauan, fase remediasi, field permintaan scan |
| Copy UI terautentikasi | Redaksi empty-state, pengaturan, tindakan triage/fix/retest, penanganan instruksi auth |
| Homepage pemasaran vendor (EN/FR) | Tiga area produk, termasuk continuous red teaming; klaim auto-triage/autofix lintas produk dan threat-model yang memperbaiki diri sendiri; tidak ada internal red-team |

**Terbukti:** keberadaan rute dan field; nama enum dan status; perilaku PR check/comment/gating sebagaimana didokumentasikan; fase remediasi; batas 500 file; perilaku config/rules; field validation/dynamic-verification.

**Disimpulkan:** urutan dan implementasi persis dari analisis taint statis, prompting LLM, dan validasi; apakah setiap pemindaian PR melakukan pengujian dinamis; engine parsing/analisis statis mana yang dipakai di sisi server.

**Tidak diketahui:** implementasi server, provider model, teks prompt, internal rule engine, formula scoring/peringkat internal, dan pipeline continuous red teaming (penjadwalan, cakupan, topologi agen, output). Klien hanya mengekspos set model `Default` / `Legacy` dan akuntansi biaya/token, bukan nama provider.

## 3. Cara kerja pemeriksaan PR

### 3.1 Pemicu dan eligibilitas

- Di GitHub, integrasi adalah GitHub App; GitLab/Bitbucket/Azure DevOps memiliki alur yang setara. Webhook dikirim saat PR/MR dibuka atau diperbarui. Model status pengiriman (`Webhooks delivering` / `failing` / `Webhook status unavailable`) ditampilkan di UI.
- PR Review diaktifkan per repo. Draft dan PR dari fork atau kontributor luar dapat dilewati tanpa komentar; skip lain memposting alasan di PR selama komentar diaktifkan.
- Setiap pemindaian PR/MR mendukung **hingga 500 file yang berubah**; PR yang lebih besar dilewati (dokumentasi publik).
- Perintah mention force-review (misalnya mention bot di komentar PR) memaksa tinjauan ketika config sebaliknya akan mengecualikan PR.
- Record pemeriksaan membawa `checkRunId`, `headSha`, `installationId`, `prNumber`, owner/nama repo, identitas author PR, sebuah `prReviewReactionId`, dan enum status `pending / in_progress / completed / failed / cancelled / skipped`.

### 3.2 Konfigurasi dan gating

File konfigurasi repo dibaca dari **branch default** agar PR tidak dapat mengubah aturannya sendiri. File mendukung:

- `exclude.{branches,labels,keywords,paths,authors}` dan `include.{branches,labels,...}`. Pengecualian path hanya berlaku bila **setiap** file yang berubah cocok.
- `fail_on.severity`: `critical | high | medium | low | info`. Tanpa itu, pemeriksaan tetap hijau ketika pemindaian selesai; temuan hanya berupa komentar. Dengannya, pemeriksaan gagal bila temuan **terbuka atau terkonfirmasi valid** berada pada atau di atas ambang.
- Config repo menang per kategori; kategori yang tidak ditetapkan mewarisi default organisasi; `[]` menghapus default org.
- Konfigurasi tidak valid bersifat fail-open (entri yang hilang/rusak diabaikan; kunci tidak dikenal dilewati; ketidakcocokan tipe membuang file).

File aturan repo terpisah dari cakupan: file ini menyediakan konteks khusus aplikasi (layanan tepercaya, pola authz, area risiko, pengecualian terbatas) untuk mengurangi false positive.

Triage memperbarui pemeriksaan segera: menandai temuan yang digate sebagai `false_positive` atau `accepted_risk` dapat membuat pemeriksaan lulus; membukanya kembali membuatnya gagal lagi. Perintah umpan balik di GitHub/GitLab mencakup `!fp`, `!accepted_risk`, `!valid`, `!fixed`.

### 3.3 Output tinjauan

- Komentar inline diposting pada kode yang terdampak secara default.
- Mode output pemeriksaan GitHub adalah `annotations` atau `status-only`.
- Temuan diposting sebagai komentar PR; bila komentar source control mati, temuan tetap di platform sementara pemindaian dan status pemeriksaan tetap diperbarui.
- Untuk repo publik, temuan di luar diff menyembunyikan detail sensitif (judul, deskripsi, PoC, lokasi file); temuan inline pada kode yang berubah tetap terlihat.
- Record pemindaian melacak `pr_number`, `pr_url`, `pr_lines_added`, `pr_lines_removed`, `scan_type` (`pr` atau `full`).

### 3.4 Hubungan dengan area produk lain

- **Whitebox pentest** menggunakan kosakata finding dan verification yang sama (`scan_type: full`, URL target, instruksi auth, `dynamic_verdict`, `dynamic_evidence`, retest). Pemeriksaan PR dapat diperlakukan sebagai jalur berkelanjutan yang terbatas pada diff melalui platform yang sama.
- **Continuous red teaming** dipasarkan sebagai "simulate a persistent adversary" tetapi tidak memiliki dokumentasi teknis publik. Area ini mungkin berbagi model finding, triage, dan threat model, tetapi hal itu belum terverifikasi; jangan asumsikan model scanner atau penjadwalannya dalam implementasi.
- Loop bersama adalah finding -> umpan balik triage -> pembaruan threat model -> sinyal tinjauan/pentest yang lebih baik. Klien mengekspos timestamp threat model dan aktivitas triage, bukan algoritme pembaruannya.

## 4. Pipeline deteksi kerentanan hasil rekonstruksi

```mermaid
flowchart TB
  W["GitHub/GitLab webhook<br/>PR opened / updated"] --> E{"Eligibility<br/>draft? fork? excluded? >500 files?"}
  E -->|skip| SK["Check: skipped<br/>(reason in status)"]
  E -->|run| CTX["Assemble context<br/>diff @ head SHA + repo index<br/>+ threat model + rules.md + prior triage"]
  CTX --> SA["Static analysis<br/>symbols, call graph,<br/>taint/data-flow rules"]
  CTX --> LLM["LLM review agents<br/>changed hunks + repository context"]
  CTX --> DEP["Dependency verdicts<br/>known-malicious / OSV feeds"]
  SA --> CAND["Candidate findings<br/>file, code, taint path, CWE/OWASP"]
  LLM --> CAND
  DEP --> CAND
  CAND --> VAL["Validator agent<br/>verified/unverified claims"]
  VAL --> DYN{"requires verification<br/>and auth/target available?"}
  DYN -->|yes| DVER["Sandbox/browser verification<br/>confirmed / partial / not reproduced / blocked"]
  DYN -->|no| DEDUP
  DVER --> DEDUP["Dedup + fingerprint<br/>detection_count, duplicate_of, similarity"]
  DEDUP --> PUB["Publish<br/>inline comments + check run<br/>(annotations or status-only)"]
  PUB --> GATE{"fail_on severity<br/>and open/valid finding?"}
  GATE -->|yes| RED["Check: failure"]
  GATE -->|no| GREEN["Check: success"]
  PUB --> TRIAGE["Triage / feedback<br/>!valid !fp !accepted_risk !fixed"]
  TRIAGE --> PUB
  TRIAGE --> FIX["Remediation agent<br/>validate → minimal fix → tests → PR"]
  FIX --> RETEST["Retest<br/>verified_fixed / not_fixed"]
```

### 4.1 Perakitan konteks

Record pemindaian dan model klien menunjukkan pengindeksan repo dengan `symbol_count`, `total_repo_tokens`, `unsupported_languages`, `commit_sha`, `from_cache`, biaya yang diprediksi, dan field provider/status. Unduhan call graph terpisah tersedia untuk pemindaian. Threat model dihasilkan otomatis pertama kali PR ditinjau di repo (atau saat dokumen konteks diunggah), dan dapat disintesis di tingkat aplikasi lintas repo. Tinjauan juga mengonsumsi file aturan repo dan umpan balik triage sebelumnya.

Tujuan yang kemungkinan: memberi peninjau pandangan kode yang berubah yang ringkas dan terindeks secara semantik plus konteks reachability (call graph, threat model), alih-alih teks repo mentah.

### 4.2 Penemuan kandidat statis

Skema finding adalah bukti terkuat dari analisis data-flow:

- `affected_file`, `affected_code`
- `taint_path` (ordered collection)
- `cwe_id`, `owasp_category`
- `category`, `title`, `description`, `recommendation`
- `proof_of_concept`
- `scan_pr_number`, `scan_pr_url`, `scan_type`

`taint_path` ditambah call graph yang dapat diunduh menyiratkan pelacakan data-flow source-to-sink, bukan hanya pencocokan pola. Rule engine persisnya tidak terekspos; kandidat dapat berasal dari rule bawaan, aturan repo, dan tinjauan LLM.

### 4.3 Tinjauan LLM dan validasi

String dan skema klien mengekspos:

- "Review agent", "Agents", "Delegating to subagent", "Delegated to subagent".
- "Starting validation agent...", "View validation activity", "Validated during triage".
- Objek validasi: `verified_claims`, `unverified_claims`, `evidence_summary`, `validation_output`, `blocker_detail`.
- Ringkasan tinjauan dengan `conclusion`, `riskRating`, `riskRationale`, `narrativeMarkdown`, `nextSteps`, `severityCounts`, dan `model`.

Rekonstruksi paling aman adalah desain dua pass: **reviewer** mengusulkan temuan dari diff plus konteks repo, dan **validator** mencoba memalsukan atau mengonfirmasi setiap klaim terhadap kode dan bukti. Hanya klaim tervalidasi yang layak untuk gating.

### 4.4 Verifikasi dinamis opsional

Model pemindaian berisi `requires_verification`, `has_auth_instructions`, `auth_verification_status`, dan `auth_verification_failure_reason`. Temuan membawa `dynamic_verdict` (`confirmed`, `partially_confirmed`, `not_reproduced`, `blocked`) dan `dynamic_evidence`. Copy UI memperingatkan bahwa instruksi auth dibagikan ke agen AI untuk pengujian dan merekomendasikan lingkungan pengujian.

Ini adalah tahap verifikasi sandbox/browser. Tahap ini opsional dan lebih menonjol di whitebox pentest, tetapi skema pemindaian PR mendukungnya.

### 4.5 Dedup dan triage

Record finding mencakup `detection_count`, `duplicate_of`, `first_seen_at`, `last_seen_at`, `first_seen_scan_id`, `state`, `verification_status`, dan `latest_state_change`. Satu varian mencakup `embedding` dan `similarity`, yang menunjukkan pencocokan duplikat semantik. Status:

- Status finding: `open`, `true_positive`, `false_positive`, `accepted_risk`, `resolved`, `closed`.
- Verifikasi triage: `pending`, `approved`, `rejected`.
- Verdict dinamis: `confirmed`, `partially_confirmed`, `not_reproduced`, `blocked`.

### 4.6 Remediasi

Dokumentasi remediasi dan skema fix sependapat:

1. Validasi temuan: uji exploitabilitas; bila tidak terjangkau/sound, tandai `false_positive` alih-alih mempatch.
2. Implementasikan fix yang benar dan minimal.
3. Jalankan test suite repo, tambahkan regression test yang relevan, dan verifikasi fix.
4. Commit ke branch fix dan buka PR/MR.

Record fix: `base_commit_sha`, `unified_diff`, `commit_message`, `pr_title`, `pr_body`, `reason`, `summary`, `cost_usd`, `task_id_cli`, dan verification `{notes, reproduced, regression_test_added, test_command, test_output}`. Status fix: `dispatched`, `pr_created`, `no_fix`, `false_positive`, `failed`, `stopped_cap_exceeded`, `pr_closed`. Verifikasi: `not_requested`, `pending`, `verified_fixed`, `not_fixed`.

## 5. Model data yang patut ditiru di ARTEX

Ini adalah nama field klien, bukan skema server. Nama-nama ini tetap merupakan model target yang berguna.

| Konsep | Field penting |
| --- | --- |
| Tugas pemeriksaan PR | `checkRunId`, `headSha`, `installationId`, `prNumber`, `repositoryOwner`, `repositoryName`, `pr_author_login`, `prReviewReactionId`, `status` |
| Pemindaian | `scan_type` (`pr`/`full`), `pr_number`, `pr_url`, `branch`, `commit`, `current_step`, `display_status`, `model` (`default`/`legacy`), `requires_verification`, `has_auth_instructions`, `triage_enabled`, `findings_summary`, `credits_used`, `pr_lines_added/removed` |
| Temuan | `affected_file`, `affected_code`, `taint_path[]`, `cwe_id`, `owasp_category`, `severity`, `category`, `title`, `description`, `recommendation`, `proof_of_concept`, `detection_count`, `duplicate_of`, `state`, `verification_status`, `dynamic_verdict`, `dynamic_evidence`, `scan_pr_number/url`, `first_seen_at`, `last_seen_at`, `resolved_at` |
| Validasi | `verified_claims[]`, `unverified_claims[]`, `evidence_summary`, `validation_output`, `blocker_detail` |
| Ringkasan tinjauan | `conclusion`, `riskRating`, `riskRationale`, `narrativeMarkdown`, `nextSteps`, `severityCounts`, `model` |
| Pengindeksan repo | `symbol_count`, `total_repo_tokens`, `unsupported_languages[]`, `provider`, `from_cache`, `commit_sha`, batas biaya yang diprediksi |
| Fix | `fix{base_commit_sha, unified_diff}`, `pr_title`, `pr_body`, `commit_message`, `status`, `verification{reproduced, regression_test_added, test_command, test_output, notes}` |

Nilai status pemindaian yang diamati: `pending`, `running`, `completed`, `failed`, `stopped`, `cancelled`, `skipped`, `pending_verification`, `pending_triage`, `draft`, `estimating`, `estimated`.

## 6. Cara pemeriksaan menentukan lulus atau gagal

Pemeriksaan bersifat **advisory secara default** secara sengaja. Pemindaian yang selesai berwarna hijau; temuan tidak memblokir. `fail_on.severity` mengaktifkan gating. Hanya temuan terbuka atau terkonfirmasi valid yang dihitung. Triage segera menghitung ulang pemeriksaan, dan config dibaca dari branch default.

Untuk ARTEX ini berarti runner pemeriksaan harus memisahkan:

- **Hasil pemindaian** (completed/failed/cancelled/skipped) dari
- **Hasil gate** (success/failure berdasarkan kebijakan + disposisi finding saat ini).

Memisahkan keduanya menghindari kesalahan umum berupa pemeriksaan yang gagal karena scanner crash, atau lulus karena temuan ditolak di platform tetapi tidak dihitung ulang.

## 7. Cetak biru integrasi ARTEX

ARTEX saat ini adalah sistem pentest otonom: backend Go, UI Next.js, PostgreSQL, dual graph (aset + eksplorasi), agen planner/worker, traffic proxy, findings, dan retests. Sistem ini **tidak** memiliki subsistem tinjauan PR GitHub. Desain berikut menambahkan satu subsistem tanpa mengubah ARTEX menjadi platform analisis statis penuh pada hari pertama.

### 7.1 Prinsip desain

- Gunakan ulang findings/retests/notifications; jangan buat model kerentanan paralel.
- Perlakukan konten repo dan teks PR sebagai input tidak tepercaya (prompt injection, secrets).
- Pisahkan gate deterministik (eligibility, config, fail_on) dari deteksi probabilistik (kandidat LLM/statis).
- Buat setiap pemindaian idempotent berdasarkan `(repository, head_sha)`.
- Pertahankan pemeriksaan advisory secara default; gating adalah kebijakan eksplisit.
- Jangan pernah menjalankan kode repo yang tidak tepercaya di host. Verifikasi dinamis berjalan di batas sandbox/proxy yang ada.

### 7.2 Tata letak paket yang diusulkan

```
codereview/
  webhook.go      GitHub/GitLab webhook verification and event normalization
  model.go        Scan, CheckRun, PullRequest, Finding, FixRun, enums
  diff.go         unified-diff parsing, hunk→file mapping, 500-file cap
  config.go       .artex/config.yaml (repository policy)
  index.go        repository snapshot + symbol/call-graph index
  rules.go        .artex/rules.md, org/repo rules, path/author/label filters
  analyze.go      deterministic rules + taint candidate extraction
  review.go       LLM reviewer agent (diff + context)
  validate.go     validator agent (claims, reachability, false-positive checks)
  dynamic.go      optional verification through ARTEX target/traffic tooling
  dedup.go        fingerprints + embeddings + duplicate_of
  publish.go      GitHub check run + inline annotations/comments
  fix.go          remediation run and fix-PR creation
  retest.go       post-fix verification and state transitions
```

Setiap paket harus mengekspos interface, bukan state global, agar pipeline dapat berjalan di engine yang ada atau sebagai worker terpisah.

### 7.3 Penyimpanan

Tambahkan skema code-review kecil alih-alih membebani `findings`:

- `cr_repositories`: provider, id instalasi, owner/name, enabled, branch default, hash config, status indeks.
- `cr_pull_requests`: repo id, number, head SHA, base SHA, author, flag draft/fork, state, `check_run_id`, `check_conclusion`, `check_output_mode`, `last_event_at`.
- `cr_scans`: PR id, head SHA, status, current step, set model, counter token/biaya, started/finished, error.
- `cr_findings`: scan id, fingerprint, file, rentang baris, taint path JSONB, CWE, OWASP, severity, title, description, recommendation, PoC, detection count, duplicate_of, state, verification status, dynamic verdict/evidence, resolved_at.
- `cr_fix_runs`: finding id, status, base commit, unified diff, test command/output, flag reproduced/regression, URL PR, cost.
- `cr_feedback`: finding id, actor, command/state, reason, created_at, check recomputed_at.

Sebagai alternatif, perluas `findings` dengan `source`, `file`, `line`, `fingerprint`, `cwe`, `owasp`, `taint_path` yang nullable; tetapi tabel terpisah menjaga temuan pentest dan temuan kode tetap dapat dipisahkan dengan bersih dan menghindari perubahan kontrak API yang ada.

### 7.4 Permukaan API

- `POST /api/webhooks/github`: verifikasi `X-Hub-Signature-256`, normalisasi event `pull_request`, antrekan.
- `POST /api/codereview/pull-requests/{id}/review`: paksa tinjauan (setara mention bot di komentar PR).
- `GET /api/codereview/pull-requests/{id}`: status, check, findings.
- `GET /api/codereview/findings`: filter: repo, PR, severity, state, CWE/OWASP.
- `PATCH /api/codereview/findings/{id}`: state triage, severity, reason; hitung ulang check.
- `POST /api/codereview/findings/{id}/fix`: mulai remediasi (idempotent).
- `POST /api/codereview/findings/{id}/retest`: setelah fix.
- `GET /api/codereview/repos/{id}/index`: statistik indeks dan bahasa yang tidak didukung.

Rute server di ARTEX menggunakan gaya Go 1.22+ `mux.HandleFunc("METHOD /path/{id}", ...)`; ikuti gaya itu.

### 7.5 Siklus hidup PR

1. Verifikasi signature webhook; tolak pengiriman replay menggunakan delivery id.
2. Upsert `cr_pull_requests` berdasarkan `(repo, number)`; abaikan event untuk `head_sha` yang sudah dipindai.
3. Muat config dari **branch base/default**; evaluasi include/exclude; lewati draft/fork/kontributor luar; terapkan batas file yang berubah.
4. Buat `cr_scan` dengan status `pending`; setel check ke `in_progress` dengan `details_url` yang stabil.
5. Ambil diff dan metadata base/head; parse hunk; petakan temuan ke rentang baris yang berubah.
6. Bangun/perbarui indeks repo (inkremental berdasarkan commit; cache berdasarkan `(repo, commit)`).
7. Jalankan rule deterministik dan ekstraksi taint; jalankan LLM reviewer; gabungkan kandidat berdasarkan fingerprint.
8. Validasi setiap kandidat; buang kandidat yang tidak terjangkau/false; jalankan verifikasi dinamis secara opsional.
9. Dedup, tetapkan ID tampilan, simpan temuan.
10. Publikasikan komentar inline (menghormati redaksi repo publik) dan check run (`annotations` atau `status-only`).
11. Hitung gate dari kebijakan + temuan terbuka/valid; transisikan check ke `completed`.
12. Saat triage, hitung ulang gate dan hapus/perbarui komentar yang basi secara opsional.
13. Pada `!fixed` atau commit baru, jadwalkan retest; pada `verified_fixed`, tandai `resolved`.

### 7.6 Peran agen dan prompt

- **Reviewer** (`codereview/review.go`): masukan = hunk yang berubah + ringkasan file + neighbourhood call-graph + threat model + rules. Keluaran = kandidat finding dengan file/baris, category, severity, tebakan CWE/OWASP, evidence, dan usulan taint path.
- **Validator** (`codereview/validate.go`): masukan = kandidat + kode di sekitarnya + fakta reachability + umpan balik sebelumnya. Keluaran = `verified_claims`, `unverified_claims`, `evidence_summary`, `validation_output`, `blocker_detail`, dan saran disposisi akhir. Validator harus dapat menyatakan "not exploitable" dan menekan temuan.
- **Fixer** (`codereview/fix.go`): masukan = finding tervalidasi + snapshot repo. Keluaran = unified diff minimal, commit message, judul/body PR, test command, dan catatan verifikasi.
- **Retester** (`codereview/retest.go`): jalankan ulang reproduksi atau pengujian yang relevan terhadap commit yang diperbaiki; hasilkan `verified_fixed` atau `not_fixed`.

Gunakan `llmpool` ARTEX yang ada untuk pemilihan provider, anggaran token per run, retry, dan pencatatan penggunaan. Simpan metadata model/provider dan biaya per pemindaian, sesuai visibilitas `LLM calls` / `Tokens (in/out)` produk referensi.

### 7.7 Analisis statis untuk basis kode Go

Pass pertama yang pragmatis:

- Parser **Tree-sitter** untuk bahasa yang Anda dukung; simpan simbol, import, dan call edges.
- **Call graph** dari definisi + referensi (mulai intra-repo; tandai dynamic dispatch yang tidak teratasi sebagai unknown).
- **Aturan taint** untuk source/sink umum (HTTP handler, SQL, template rendering, command execution, file path, deserialization) dengan sanitizer eksplisit.
- **Aturan kustom** dari `.artex/rules.md` dan config repo; izinkan pengecualian path/label/author.
- **Verdict dependensi**: lookup OSV/advisory opsional ditambah feed paket known-malicious, ditampilkan sebagai kategori finding terpisah.

Jangan klaim reachability seluruh program bila call graph parsial. Catat `unknown` untuk edge yang tidak teratasi; ini mencerminkan `unsupported_languages` produk referensi dan batasan call graph-nya.

### 7.8 Publisher pemeriksaan

- Gunakan GitHub Checks API dengan `name`, `head_sha`, `status`, `conclusion`, `output.title`, `output.summary`, dan annotations (file, start_line, end_line, annotation_level, message).
- Mode `status-only` menghilangkan annotations dan hanya melaporkan ringkasan/status check.
- `fail_on.severity` dipetakan ke gate; urutan severity: `critical > high > medium > low > info`.
- Saat skip, posting `conclusion: skipped` dengan alasan bila komentar diaktifkan.
- Repo publik: redaksi judul/deskripsi/PoC/lokasi file untuk temuan di luar diff; pertahankan temuan inline pada baris yang berubah tetap terlihat.
- Hitung ulang check saat triage, bukan hanya saat pemindaian selesai.

### 7.9 Remediasi dan retest

- Hanya finding tervalidasi yang layak untuk remediasi.
- Buat branch khusus; jangan pernah push ke head PR secara default.
- Jalankan test command repo yang ada di sandbox; tambahkan regression test hanya bila repo memiliki konvensi pengujian yang jelas.
- Simpan unified diff, test command/output, dan hasil reproduksi. Buka PR/MR dengan body yang menautkan finding dan evidence.
- Bila PR sumber merge di tengah run, arahkan ulang fix ke branch default (perilaku yang didokumentasikan vendor).
- Retest menjalankan ulang reproduksi/pengujian; `verified_fixed` menandai finding resolved, `not_fixed` mempertahankannya terbuka dengan evidence.

### 7.10 Keamanan, biaya, dan batasan

- **Prompt injection**: file repo, deskripsi PR, dan rules tidak tepercaya; jangan pernah biarkan entri tersebut menimpa instruksi sistem. Hapus secret sebelum mengirim ke model.
- **Eksekusi kode**: verifikasi berjalan di batas sandbox/proxy ARTEX yang ada; jangan jalankan kode repo di host server.
- **Repo publik**: terapkan redaksi sebelum mempublikasikan komentar; komentar publik dapat membocorkan kerentanan.
- **Idempotensi**: `(repo, head_sha)` adalah kunci pemindaian; perintah triage bersifat idempotent berdasarkan finding/state.
- **Kontrol biaya**: anggaran token dan kredit per PR; gagal tertutup ke `skipped` bila anggaran habis alih-alih memindai sebagian dan mempublikasikan check yang menyesatkan.
- **Kepercayaan config**: baca `.artex/config.yaml` dari branch default, bukan head PR; config tidak valid bersifat fail-open.
- **Audit**: simpan kesimpulan check, ambang kebijakan, disposisi finding, dan timestamp penghitungan ulang.

### 7.11 Peta penggunaan ulang untuk ARTEX

| Komponen ARTEX | Penggunaan ulang |
| --- | --- |
| `db/findings.go`, tabel `findings` | Kosakata status, daftar, pengelompokan, notifikasi; perluas atau cerminkan di `cr_findings` |
| `db/finding_retests.go`, `agent/retester.go` | Siklus hidup retest dan verdict `reproduced`/`fixed`/`inconclusive` |
| `server/finding_workflow.go` | Pengawatan tool untuk pembaruan finding yang digerakkan agen |
| `llmpool`, `agent/provider.go` | Pemilihan model, retry, kuota, akuntansi token |
| `traffic/`, `intercept/` | Evidence verifikasi dinamis dan replay HTTP |
| `notify/` | Alert Slack/email untuk finding yang digate dan baru |
| `guard/` | Persetujuan tool dan batas eksekusi |
| `web/` | Halaman Code Review baru dan tampilan detail PR |

### 7.12 Pengiriman bertahap

**Fase 0: ingest dan publish (tanpa deteksi).**
GitHub App/webhook, config repo, eligibilitas, parse diff, check run dengan `skipped`/`in_progress`/`completed`, idempotensi berdasarkan head SHA. Kriteria penerimaan: PR tanpa finding mendapat check hijau; PR yang dikecualikan mendapat `skipped` beserta alasannya; webhook duplikat tidak membuat pemindaian kedua.

**Fase 1: rule deterministik dan komentar.**
Indeks Tree-sitter, ruleset taint kecil, annotations inline, gate `fail_on`, hitung ulang triage. Kriteria penerimaan: handler rentan contoh ditandai pada file/baris yang tepat; triage `false_positive` membuat check hijau; kebijakan `fail_on: critical` hanya gagal pada critical/high.

**Fase 2: reviewer LLM + validator.**
Reviewer mengusulkan kandidat; validator menghasilkan klaim terverifikasi/belum terverifikasi; gabung berdasarkan fingerprint; akuntansi biaya/token. Kriteria penerimaan: kandidat false ditekan validator; pemindaian tetap hijau; penggunaan token dicatat per pemindaian.

**Fase 3: dedup, umpan balik, dan operasional.**
Dedup embedding/fingerprint, `detection_count`, tautan duplikat, perintah umpan balik (`!fp`, `!valid`, `!accepted_risk`, `!fixed`), notifikasi Slack, dashboard. Kriteria penerimaan: finding yang sama lintas commit didedup; umpan balik bertahan melewati rescan; dashboard menunjukkan tingkat fix dan tingkat suppression.

**Fase 4: remediasi dan retest.**
Agen fix, unified diff, eksekusi pengujian, PR fix, retest. Kriteria penerimaan: finding tervalidasi menghasilkan PR dengan regression test; retest menandai `verified_fixed`; fix yang gagal tetap terbuka dengan output pengujian.

**Fase 5: verifikasi dinamis.**
URL target + instruksi auth, verifikasi browser, verdict/evidence dinamis, redaksi repo publik. Kriteria penerimaan: kandidat SSRF/SQLi yang ditandai terkonfirmasi atau terbantahkan terhadap target sandbox; evidence dilampirkan; tidak ada secret yang bocor ke komentar.

### 7.13 Kriteria penerimaan untuk "pemeriksaan PR bekerja"

- Webhook sampai check dalam waktu yang terbatas; retry yang idempotent.
- Check bersifat advisory secara default; `fail_on` adalah satu-satunya pemblokir.
- Finding dipetakan ke baris yang benar-benar berubah dan mencakup file, severity, category, evidence.
- False positive dapat ditolak dari GitHub tanpa mengunjungi platform, dan check diperbarui.
- Komentar publik tidak pernah mengungkapkan PoC/secret untuk finding di luar diff.
- Setiap pemindaian mencatat model, token/biaya, commit, dan kebijakan yang digunakan.
- Tidak ada kode repo yang berjalan di luar sandbox.
- Semua transisi state terlihat dan dapat diaudit.

## 8. Pemetaan: perilaku referensi menjadi implementasi ARTEX

| Perilaku referensi | Implementasi ARTEX |
| --- | --- |
| Webhook GitHub App + check run | `codereview/webhook.go` + `publish.go` baru; instalasi GitHub App disimpan di `cr_repositories` |
| Pengindeksan repo + call graph | `codereview/index.go`; simbol tree-sitter + call edges; simpan di `cr_symbols`/`cr_call_edges` |
| Threat model + rules | Gunakan ulang dokumen konteks/task context ARTEX; tambahkan loader `.artex/rules.md` |
| Finding taint | Rule taint `codereview/analyze.go`; simpan `taint_path` JSONB |
| Agen reviewer/validator | `codereview/review.go` + `validate.go`; gunakan ulang `llmpool` |
| Verifikasi dinamis | `codereview/dynamic.go`; gunakan ulang `traffic`/intercept + sandbox |
| State machine triage | Gunakan ulang kosakata status `findings` atau `cr_findings` dengan status yang sama |
| Remediasi | `codereview/fix.go`; pembuatan branch/PR; jalankan pengujian di sandbox |
| Retest | Gunakan ulang pola `finding_retests`; tambahkan `verified_fixed`/`not_fixed` |
| Notifikasi Slack | Gunakan ulang `notify` |

## 9. Pertanyaan terbuka

- Engine analisis statis mana yang digunakan produk referensi di sisi server? Klien membuktikan data taint/call graph, tetapi bukan engine-nya.
- Apakah pemindaian PR selalu ditinjau LLM, atau hanya bila kandidat statis ada? Field model dan agen menyiratkan tinjauan LLM adalah hal yang normal.
- Bagaimana embedding repo disimpan dan diperbarui? `embedding`/`similarity` ada di satu varian finding, tetapi internal indeks tidak diketahui.
- Apa formula ranking/scoring persis untuk risiko PR? Hanya `riskRating`, `severityCounts`, dan narasi tinjauan yang terekspos.
- Bagaimana verifikasi dinamis terautentikasi ke aplikasi pelanggan? `auth_instructions` (maks 2,000 karakter) dan `auth_verification_status` terekspos; otomatisasi browser tidak.
- Apa provider model di balik `Default`/`Legacy`? Tidak ada di bundle klien.
- Bagaimana continuous red teaming menjadwalkan run, memilih cakupan, dan menyerahkan finding ke triage? Homepage mengiklankannya, tetapi tidak ada dokumentasi publik atau permukaan klien yang menjelaskannya.

## 10. Sumber

- REA Evidence: `ev_455acd3a8b10796167f2499ac63b1e131a63e48e9696065a8b6633c6f9a47b3b` (bundle terautentikasi), `ev_f0d14c017237436a907624c1d8f4db8b7a81ee9309cfa2eb9cead52f6e9dcf9b` (grafik aplikasi statis), `ev_bb2c67fec41a43f211b557d91c9aff64e11b349cf641ca34ebbcc624a81d2d99` (tangkapan layar dashboard).
- Dokumentasi vendor: `code-review/overview`, `/code-review/config`, `/code-review/rules`, `/code-review/findings-feedback`, `/platform/automations/remediation`, `/white-box-pentest/overview`, `/api-reference/scans/create-scan`, `/api-reference/hfw/get-package-verdict`.
- Bundle klien: bundle `_nuxt/ba334sRx.js` aplikasi dan chunk terkait; field/enum pesan yang dihasilkan diekstrak secara statis. Nama fungsi yang diminifikasi bukan nama tipe aslinya.

## 11. Lisensi dan penggunaan

Dokumen ini adalah analisis orisinal untuk interoperabilitas dan riset. Produk referensi bersifat proprietari; jangan salin kode, prompt, atau asetnya. Nama field yang direkonstruksi adalah observasi faktual dari skema klien publik. Setiap implementasi ARTEX harus ditulis secara independen berdasarkan spesifikasi perilaku ini dan ditinjau untuk kompatibilitas lisensi/hukum sebelum redistribusi. Continuous red teaming diiklankan sebagai penawaran ketiga tetapi tidak memiliki dokumentasi teknis publik; dokumen ini memperlakukan internalnya sebagai tidak diketahui dan di luar cakupan.
