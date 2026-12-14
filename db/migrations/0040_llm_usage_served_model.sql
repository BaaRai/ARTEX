-- 0040: llm_usage.served_model — which model ACTUALLY answered (onda 7 T3).
-- The ladder pin/promotion can serve a different model than the one requested
-- (IPI data: attacks succeed on the fallback model, not the requested one);
-- requested-vs-served attribution is the floor-confidence signal. NULL on
-- legacy rows = unknown; fresh unstamped calls default to the requested model
-- at write time (llmrec.recordUsage), never NULL.
--
-- rollback:
--   ALTER TABLE llm_usage DROP COLUMN IF EXISTS served_model;

ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS served_model text;
