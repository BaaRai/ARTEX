-- Index audit cleanup: remove indexes that are prefix duplicates, duplicated by
-- a primary key, or provably unused by the query shapes in this repository.
-- A migration is required in addition to schema.sql edits so existing
-- installations drop the indexes without editing published migration files.

-- Earlier drops hold exclusive locks until commit. Cap each lock wait in
-- this transaction, keeping any shorter operator timeout (milliseconds).
SELECT set_config('lock_timeout', '2s', true)
WHERE (SELECT setting::int FROM pg_settings WHERE name = 'lock_timeout') NOT BETWEEN 1 AND 2000;

DROP INDEX IF EXISTS idx_server_logs_id;
DROP INDEX IF EXISTS idx_av2_c_segment;
DROP INDEX IF EXISTS idx_av2_bound_domains;
DROP INDEX IF EXISTS idx_tool_usage_tool;

-- Keep the task lookup if the covering index needs repair after Open.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_index
        WHERE indrelid = to_regclass('llm_usage')
          AND indexrelid = to_regclass('idx_llm_usage_model')
          AND indisvalid
    ) THEN
        DROP INDEX IF EXISTS idx_llm_usage_task;
    END IF;
END $$;
