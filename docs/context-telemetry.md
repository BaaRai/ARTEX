# Telemetri ukuran konteks LLM (P3.5 Fase A)

Telemetri per panggilan yang hanya mencatat ukuran berjalan untuk setiap panggilan `Stream` dan `Complete` di `llmrec`. Telemetri **aktif secara default**; `ARTEX_CONTEXT_TELEMETRY=0|false|off|no` menonaktifkannya secara eksplisit, dan setelah itu tidak ada pengukuran ukuran request yang berjalan dan tidak ada baris yang ditulis ke PostgreSQL.

Fase ini mengukur komposisi konteks tanpa mengubah prompt, kebijakan compaction, atau perilaku model apa pun, sehingga Fase B (`ARTEX_BOUNDED_CONTEXT`) dan Fase C (`ARTEX_CACHE_PREFIX` / `ARTEX_COMPACTION_MEMO`) dapat dievaluasi terlebih dahulu berdasarkan angka nyata.

---

## Konfigurasi

| Variabel lingkungan | Nilai | Default |
|---|---|---|
| `ARTEX_CONTEXT_TELEMETRY` | `0`, `false`, `off`, `no` menonaktifkannya (case-insensitive); nilai lain, atau tidak disetel, tetap mengaktifkannya | aktif |

Telemetri berjalan secara independen dari `llm_record` (`recordBodies`): telemetri tetap aktif meskipun perekaman body request/response secara penuh dinonaktifkan, dan tidak menyimpan **konten prompt, tool, atau message apa pun**, hanya panjang byte, jumlah, penggunaan token, dan metadata.

### Penghentian, retensi, dan biaya tulis

Selama telemetri aktif (default), setiap panggilan LLM menghasilkan satu `INSERT` ringan ke `llm_context` (~200 byte/baris ditambah entri indeks, tanpa body), sehingga tabel bertambah satu baris per panggilan completion. Atur `ARTEX_CONTEXT_TELEMETRY=0` (dan restart) setelah kampanye pengukuran selesai untuk menghentikan semua penulisan dan pekerjaan pengukuran ukuran, atau hapus baris lama secara berkala:

```sql
DELETE FROM llm_context WHERE ts < now() - interval '30 days';
```

---

## Semantik pengukuran (`llmrec.MeasureContext`)

Setiap panggilan `Stream` dan `Complete` yang aktif akan mengukur `llm.CompletionRequest` yang sudah dirakit tepat sebelum diserahkan ke provider internal, dan menyimpan satu baris ke `llm_context` (migration `0009_llm_context.sql`) saat selesai atau terjadi error:

- **`system_static_bytes` & `system_dynamic_bytes`**:
  - `CompletionRequest.System` di `norma` adalah slice dari segmen yang dipangkas oleh `llm.joinSystem` (`strings.TrimSpace`), dibuang bila kosong, dan digabungkan dengan baris kosong (`"\n\n"`). `MeasureContext` menerapkan aturan trim yang sama persis, pembuangan segmen kosong, dan penggabungan `"\n\n"` per slice.
  - Ketika `DynamicBoundary > 0`, `System` dibagi pada `b = min(DynamicBoundary, len(System))`: `System[:b]` diukur ke `system_static_bytes` dan `System[b:]` ke `system_dynamic_bytes`.
  - Ketika `DynamicBoundary <= 0`, tidak ada pemisahan cache yang terlihat oleh provider, sehingga seluruh slice `System` diukur sebagai satu blok di `system_static_bytes` dan `system_dynamic_bytes` bernilai `0`.
  - **Alasan pilihan ini**: menempatkan satu blok yang tidak dibagi di `system_static_bytes` memastikan `system_static_bytes + system_dynamic_bytes` selalu sama dengan total byte system, dan `system_dynamic_bytes` hanya mengukur bagian yang berada setelah breakpoint cache. Boundary ini mencakup semua segmen agent (`agent/deferred.go` mengatur `len(system)`; goal decomposer mengatur 1 untuk segmen tunggalnya). Planner, worker, chat, dan main agent mengaktifkan boundary output tidak terpercaya (aktif secara default), sehingga satu segmen mereka setelah boundary tersebut adalah catatan konstan yang ditambahkan `norma` (sekitar 270 byte); goal decomposer tidak mengaktifkannya, sehingga `system_dynamic_bytes` miliknya adalah 0. Pemisahan worker `ARTEX_CACHE_PREFIX` yang bersifat opt-in juga memindahkan tail per intent ke setelah boundary.
- **`tool_count` & `tools_bytes`**: `len(req.Tools)` dan `len(json.Marshal(req.Tools))` (`0` bila tidak ada tools). `encoding/json` di Go mengurutkan kunci map secara deterministik.
- **`message_count`, `messages_user_bytes`, `messages_assistant_bytes`, `messages_other_bytes`, `last_message_bytes`**: setiap `llm.Message` diukur dengan `len(json.Marshal(msg))` dan diakumulasikan berdasarkan role (`user`, `assistant`, atau lainnya); `last_message_bytes` adalah ukuran byte hasil serialisasi dari message terakhir.
- **`tool_result_bytes`**: panjang byte hasil serialisasi dari blok konten `tool_result` di dalam message. Dilaporkan sebagai **subset informasional** dari `messages_user_bytes` (tidak ditambahkan ke denominator partisi, untuk menghindari penghitungan ganda).

### Atribusi token secara pro-rata

Alih-alih menyediakan tokenizer per provider, bagian masing-masing dari `input_tokens` nyata dihitung per panggilan berdasarkan proporsi byte:

```text
total_bytes(call) = system_static_bytes + system_dynamic_bytes + tools_bytes
                  + messages_user_bytes + messages_assistant_bytes + messages_other_bytes

share(section) = SUM(input_tokens * (section_bytes / total_bytes))
               / SUM(input_tokens)          -- over calls with total_bytes > 0 and input_tokens > 0
```

Keenam share partisi berjumlah `1.0`. `cache_read_ratio = SUM(cache_read) / NULLIF(SUM(input_tokens), 0)` (di ARTEX/Norma, `input_tokens` sudah mencakup cached token).

---

## Kueri dan agregasi

### Endpoint HTTP (memerlukan JWT admin, tanpa UI pada Fase A)

```text
GET /api/llm/context/summary?days=30&top=20&task=<optional-task-id>
```

Mengembalikan `enabled`, `by_worker_model` (panggilan, total, `cache_read_ratio`, `input_p50`/`p90`/`p99`/`max`, rata-rata ukuran tool/message/last-message, dan `shares` pro-rata), serta `top_tasks` yang diurutkan berdasarkan total `input_tokens`.

### Kueri SQL mandiri (`psql`)

```sql
WITH base AS (
    SELECT *,
           (system_static_bytes + system_dynamic_bytes + tools_bytes
            + messages_user_bytes + messages_assistant_bytes + messages_other_bytes) AS total_bytes
    FROM llm_context
    WHERE ts >= now() - interval '30 days'
)
SELECT COALESCE(NULLIF(worker,''), '(unknown)') AS worker,
       COALESCE(NULLIF(model,''), '(unknown)')  AS model,
       COUNT(*)                                  AS calls,
       SUM(input_tokens)                         AS input_tokens,
       ROUND((SUM(cache_read)::numeric / NULLIF(SUM(input_tokens), 0))::numeric, 3) AS cache_read_ratio,
       PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY input_tokens) AS p50_input,
       PERCENTILE_CONT(0.90) WITHIN GROUP (ORDER BY input_tokens) AS p90_input,
       PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY input_tokens) AS p99_input,
       ROUND((SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens * (system_static_bytes::double precision / total_bytes) ELSE 0 END)
             / NULLIF(SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens::double precision ELSE 0 END), 0))::numeric, 3) AS share_sys_static,
       ROUND((SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens * (system_dynamic_bytes::double precision / total_bytes) ELSE 0 END)
             / NULLIF(SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens::double precision ELSE 0 END), 0))::numeric, 3) AS share_sys_dynamic,
       ROUND((SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens * (tools_bytes::double precision / total_bytes) ELSE 0 END)
             / NULLIF(SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens::double precision ELSE 0 END), 0))::numeric, 3) AS share_tools,
       ROUND((SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens * (messages_user_bytes::double precision / total_bytes) ELSE 0 END)
             / NULLIF(SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens::double precision ELSE 0 END), 0))::numeric, 3) AS share_user,
       ROUND((SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens * (tool_result_bytes::double precision / total_bytes) ELSE 0 END)
             / NULLIF(SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens::double precision ELSE 0 END), 0))::numeric, 3) AS share_tool_result_subset,
       ROUND((SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens * (messages_assistant_bytes::double precision / total_bytes) ELSE 0 END)
             / NULLIF(SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens::double precision ELSE 0 END), 0))::numeric, 3) AS share_assistant
FROM base
GROUP BY 1, 2
ORDER BY input_tokens DESC;
```

---

## Laporan baseline Fase A dan rekomendasi untuk Fase B dan C

> **Catatan ruang lingkup pengukuran**: Tidak ada run LLM produksi langsung yang dijalankan di lingkungan verifikasi lokal ini. Angka di bawah berasal dari fixture representatif yang dapat direproduksi di `db/llm_context_test.go` (`TestLLMContextRepresentativeFixtureReport`), yang diparameterisasi dari `plannerSystem` (~12.5 KiB) dan `workerSystem` (~11 KiB) aktual di ARTEX, set skema tool (14 sampai 16 tools, ~9 sampai 10.5 KiB), 5 round planner (masing-masing 2 turn), dan 2 intent worker (masing-masing 10 turn dengan output Bash/tool sebesar 3.5 sampai 8.5 KiB), yang digabungkan dengan audit statis terhadap `agent/planner.go`, `agent/worker.go`, `agent/prompt.go`, dan `agent/deferred.go`. Operator sebaiknya menangkap 3 sampai 5 task nyata dengan `ARTEX_CONTEXT_TELEMETRY=1` sebelum mengaktifkan Fase B atau Fase C secara default.

### Rincian fixture representatif

| Lane / Model | Panggilan | Total input | p50 / p90 / Max | Rasio cache read | `sys_static` | `sys_dynamic` | `tools` | `user` (subset `tool_result`) | `assistant` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `worker` / `claude-sonnet-4` | 20 | 299,000 | 15,075 / 21,535 / 22,525 | 84.9% | 18.4% | 0.0% | 17.6% | 57.3% (`46.4%`) | 6.8% |
| `planner` / `claude-sonnet-4` | 10 | 79,060 | 7,906 / 8,971 / 9,387 | 48.5% | 39.5% | 0.0% | 29.1% | 29.2% (`0.7%`) | 2.2% |

### Rekomendasi eksplisit

#### Fase B: konteks terbatas (`ARTEX_BOUNDED_CONTEXT`)
- **Rekomendasi: lanjutkan (opt-in terlebih dahulu), ROI tertinggi pada run `worker` yang dalam.**
- **Perkiraan keuntungan**: Pada trajectory worker representatif, `messages_user` menyumbang **57.3%** dari total input token, dengan **output `tool_result` saja mewakili 46.4%** (dan tumbuh secara kuadratik antar turn pada sesi Bash/scanner yang panjang). Pembatasan/compaction pada output tool lama di worker (menjaga turn terbaru tetap verbatim dan meringkas/memangkas payload `tool_result` yang sudah lama) menargetkan sumber konsumsi token tunggal terbesar (pengurangan input token yang realistis sebesar 25 sampai 45% pada worker 10 sampai 30 turn, serta latensi p90/p99 yang lebih rendah).
- **Risiko**: Pemangkasan agresif pada output tool sebelumnya dapat menghilangkan credentials, endpoint, atau baris error persis yang diperlukan untuk exploit chaining atau evidence binding, dan memutasi message sebelumnya di dalam sesi multi-turn yang sedang berjalan **membatalkan prompt cache prefix** (mengubah turn `cache_read` yang murah menjadi re-prefill tanpa cache bila dipicu terlalu sering). Lakukan pembatasan hanya pada boundary compaction eksplisit, atau keluarkan body `tool_result` yang besar pada saat insertion sebelum masuk ke cached prefix.

#### Fase C: stabilisasi cache prefix (`ARTEX_CACHE_PREFIX` / `ARTEX_COMPACTION_MEMO`)
- **Rekomendasi: lanjutkan dengan pemisahan prefix `worker` yang terarah (`ARTEX_CACHE_PREFIX`); verifikasi perilaku cache antar-round pada `planner` dan `ARTEX_COMPACTION_MEMO` menggunakan data live `ARTEX_CONTEXT_TELEMETRY=1` sebelum mengubah keduanya.**
- **Volatilitas system prompt aktual per lane (prompt bawaan)**:

  Di production, `system_dynamic` hanya berisi catatan output tidak terpercaya yang konstan (sekitar 270 byte, pada lane yang mengaktifkan boundary tersebut), karena `agent/deferred.go` selalu mengatur `DynamicBoundary = len(system)`; pemisahan worker `ARTEX_CACHE_PREFIX` yang bersifat opt-in mengaturnya menjadi 1 dan memindahkan tail per intent ke setelahnya. Nilai 0.0% pada tabel berasal dari fixture representatif (`TestLLMContextRepresentativeFixtureReport`), yang tidak memodelkan `system_dynamic`. Audit terhadap template bawaan dan perakitan di `agent/worker.go` dan `agent/planner.go` menunjukkan hal yang benar-benar bervariasi:

  | Lane | Stabil per task | Berubah per intent / round |
  |---|---|---|
  | `worker` | Dasar `workerDefaultTmpl` (`ProxyAddr`, `DataDir`), `untrustedContentTail`, `workerTrafficBlock`, `noiseProfileBlock`, `frameLessonsBlock` (level task), `constraintBlock` (level task, stabil kecuali operator mengedit constraints), `def.FindingGuidance`, `<available-deferred-tools>` | `workerArtifactSpec(runDir)` (`tasks/<id>/i<intentID>`), `renderIntentTask(intent)`, blok JSON target-assets intent, instruksi peluncuran penutup |
  | `planner` | `plannerSystem` (`goal`, `dataDir`, `workDir`/`taskDir`, `untrustedDataRules`, `artifactSpec(taskDir)`, `noiseProfileBlock`), `frameLessonsBlock`, `def.FindingGuidance`, `<available-deferred-tools>` | `constraintBlock(ts)` dihitung ulang setiap round (stabil kecuali operator mengubah constraints; overview graf situasional sudah berada di user turn) |
  | Prompt kustom saja | - | `{{.Now}}` (`agent/prompt.go:46`, resolusi 1 detik). Template bawaan **tidak** mereferensikan `{{.Now}}` (`text/template` di Go mengabaikan field `Now` yang tidak digunakan); hal ini hanya memengaruhi prompt yang dikustomisasi operator dan secara eksplisit menggunakan `{{.Now}}`. |

- **Perkiraan keuntungan**:
  - **Pemakaian ulang cache turn-1 pada `worker` (nyata, didukung code)**: Saat ini `workerArtifactSpec(runDir)` digabungkan ke dalam `sysBody` tunggal sebelum `noiseProfileBlock`, lessons, constraints, `renderIntentTask(intent)`, dan blok target-assets, sehingga setiap spawn worker sibling merusak prompt cache mulai dari `runDir` dan seterusnya. Pemisahan minimal `ARTEX_CACHE_PREFIX=1` yang disertakan pada Fase C menempatkan prefix sebelum `workerArtifactSpec(runDir)` (`body` + `untrustedContentTail` + `workerTrafficBlock`) **sebelum** `DynamicBoundary = 1` (`system_static`) dan menyisakan semua yang mulai dari `workerArtifactSpec(runDir)` dan seterusnya (`workerArtifactSpec(runDir)` + `noiseProfileBlock` + lessons + constraints + `renderIntentTask(intent)` + JSON target assets + baris peluncuran penutup + `def.FindingGuidance` + `<available-deferred-tools>`) **setelah** `DynamicBoundary = 1` (`system_dynamic`) dalam urutan aslinya yang persis. Hal ini menjaga prompt gabungan yang terlihat tetap identik per byte dan menjaga intent terlindungi dari compaction di dalam `System`, sambil memungkinkan worker sibling dalam task yang sama untuk berbagi prefix cache `system_static + tools` pada turn 1 (dalam fixture, `system + tools` adalah 36.0% dari input worker agregat dan ~76.8% dari input turn-1, 21.5 KiB / 28.0 KiB, meskipun fixture tidak mengisolasi suffix per-intent; ukur prefix yang dapat dibagikan secara persis secara live). Memindahkan blok task-stable yang tersisa (`noiseProfileBlock`, lessons, constraints, `def.FindingGuidance`, `<available-deferred-tools>`) ke sebelum boundary akan memerlukan pengurutan ulang section relatif terhadap `workerArtifactSpec(runDir)` dan dibiarkan sebagai optimasi potensial di masa depan di luar PR ini.
  - **Rasio cache antar-round pada `planner` (hipotesis yang belum terverifikasi)**: Fixture di atas mengasumsikan cache miss pada turn-1 di setiap round planner (menghasilkan 48.5%), yang **tidak** ditunjukkan oleh code bawaan karena `plannerSystem` stabil per task. Cache miss antar-round yang nyata tetap dapat terjadi karena kedaluwarsa TTL cache provider di antara round, pengeditan constraint, atau perubahan daftar tool akibat tool-RAG; anggap keuntungan cache planner apa pun sebagai hipotesis yang perlu diukur dengan `ARTEX_CONTEXT_TELEMETRY=1` pada task nyata, bukan penghematan yang terbukti.
- **Risiko**: Rendah untuk pemisahan `ARTEX_CACHE_PREFIX` pada `worker` (pemisahan boundary murni menggunakan kontrak `DynamicBoundary` yang sudah ada di `norma`, tanpa pengurutan ulang teks sama sekali; prompt kustom yang menggunakan `{{.Now}}` tetap menjadi edge case eksplisit). Sedang untuk `ARTEX_COMPACTION_MEMO` (penyuntikan memo compaction mengubah kontinuitas penalaran model dan hanya bermanfaat pada task yang berulang kali memicu compaction; verifikasi terlebih dahulu dengan data live `ARTEX_CONTEXT_TELEMETRY=1`).

---

## Fase C: pemisahan cache prefix worker (`ARTEX_CACHE_PREFIX`)

`ARTEX_CACHE_PREFIX` (**aktif secara default**; atur ke `0`, `false`, `off`, atau `no`, case-insensitive, untuk menonaktifkannya) mengaktifkan pemisahan system prompt minimal tanpa pengurutan ulang untuk lane **`worker`** saja, sehingga worker sibling dalam task yang sama dapat berbagi prefix statis yang dapat di-cache tanpa mengubah teks yang terlihat oleh model:

- **Segmen statis (`System[0]`, sebelum `DynamicBoundary = 1`)**: `body + untrustedContentTail + workerTrafficBlock`.
- **Segmen dinamis (`System[1]`, setelah `DynamicBoundary = 1`)**: `workerArtifactSpec(runDir) + noiseProfileBlock + lessons + constraints + renderIntentTask(intent) + target assets + launch instruction + FindingGuidance + <available-deferred-tools>` (dalam urutan asli yang persis). Awalan `"\n\n"` dari `workerArtifactSpec` terserap karena provider menggabungkan segmen dengan `"\n\n"`, sehingga `strings.Join(System, "\n\n")` tetap identik per byte dengan prompt lama yang tidak dibagi.
- **Opt-out / tidak berubah**: Mengatur `ARTEX_CACHE_PREFIX=0` memulihkan segmen lama yang tidak dibagi dan `DynamicBoundary`. `planner`, `mainagent`, `chat`, dan `goals` sepenuhnya tidak berubah terlepas dari flag tersebut.
- **Catatan prompt kustom**: Pemisahan ini hanya mencakup suffix bawaan yang dimulai pada `workerArtifactSpec(runDir)`. Jika operator mengkustomisasi prompt `worker` di database agar menyertakan `{{.Now}}` (resolusi 1 detik), timestamp tersebut tetap berada di dalam `System[0]` dan akan terus membuat prefix statis berubah-ubah antar spawn.
- **Mengukur dampak live**: Aktifkan `ARTEX_CONTEXT_TELEMETRY=1` pada task nyata dan bandingkan share `system_static` / `system_dynamic` serta `cache_read_ratio` melalui `GET /api/llm/context/summary`.
