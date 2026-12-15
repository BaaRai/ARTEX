# Indeks online untuk query task

`20261115-task-query-indexes.sql` menambahkan dua indeks PostgreSQL untuk query yang sudah ada:

- `activity(tool_use_id) INCLUDE (is_error) WHERE kind = 'tool_result'` mendukung join tool-result di `db/commands.go` (`LEFT JOIN activity r ON r.tool_use_id = u.tool_use_id AND r.kind = 'tool_result'`). Join tersebut tidak membatasi exploration ID pada baris hasil, sehingga `idx_act_tool_call (exploration_id, tool_use_id, id)` yang sudah ada memiliki leading key yang salah untuk join ini.
- `llm_usage((COALESCE(task_id, '')), model) INCLUDE (task_id, input_tokens, output_tokens, cache_read, cache_write)` mencakup agregasi model per task di `db/llm_usage.go` (`TokenByModel`). Query tersebut memfilter `COALESCE(task_id,'') = $1` dan mengelompokkan berdasarkan `model`. Ekspresi tersebut cocok dengan predikat itu; indeks `idx_llm_usage_model (task_id, model)` yang sudah ada tidak dapat melayaninya.

## Penerapan

```sh
psql -X -v ON_ERROR_STOP=1 -d <database> -f scripts/sql/20261115-task-query-indexes.sql
```

Jalankan di luar transaksi: `CREATE INDEX CONCURRENTLY` tidak dapat dijalankan di dalam transaksi, jadi jangan bungkus file ini dengan `BEGIN`/`COMMIT` atau gunakan `psql -1`. Gunakan autentikasi PostgreSQL normal yang digunakan deployment.

Kedua indeks dibuat secara konkuren, sehingga pembacaan dan penulisan normal tetap berjalan. Skrip ini menetapkan timeout penguncian 5 detik, timeout statement 10 menit, dan sumber daya pemeliharaan yang dibatasi. `VACUUM (ANALYZE)` terakhir adalah vacuum biasa, bukan `VACUUM FULL`; vacuum ini memperbarui visibility dan statistik sehingga covering index dapat melayani index-only scan.

Ini adalah langkah pemeliharaan eksplisit yang dilakukan sekali, bukan migrasi bernomor. `db/migrate.go` menjalankan setiap file migrasi di dalam transaksi, tempat `CONCURRENTLY` tidak diizinkan. `CREATE INDEX` biasa saat startup akan mengunci `activity` terhadap penulisan selama seluruh proses pembuatan. Restart aplikasi atau database tidak diperlukan.

## Setelah interupsi

Skrip ini sengaja gagal jika indeks dengan nama yang sama sudah ada. Pada eksekusi sebagian, indeks pertama mungkin sudah terbuat sebelum indeks kedua gagal. Build konkuren yang terinterupsi juga dapat meninggalkan indeks yang tidak valid. Sebelum mencoba lagi, periksa status kedua indeks:

```sql
SELECT c.relname, i.indisvalid, i.indisready
FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
WHERE c.relname IN ('idx_activity_tool_result_lookup', 'idx_llm_usage_task_model_tokens');
```

Kedua indeks harus menunjukkan `indisvalid = true` dan `indisready = true`. Hapus indeks yang tidak valid atau belum ready dengan `DROP INDEX CONCURRENTLY`, atau jalankan rollback di bawah ini, lalu jalankan ulang skrip.

## Rollback

```sh
psql -X -v ON_ERROR_STOP=1 -d <database> -f scripts/sql/20261115-task-query-indexes.rollback.sql
```

Rollback menghapus hanya kedua indeks ini, secara konkuren dan hanya jika ada. Data tabel tetap dipertahankan. Periksa definisi indeks saat ini sebelum menerapkannya. Restart aplikasi tidak diperlukan.
