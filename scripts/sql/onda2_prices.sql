-- PostgreSQL 16; run against the intended ARTEX database/schema.
-- Standalone data seed: autocommit ON. Do not wrap in BEGIN or use psql -1.
-- Idempotent: UPDATEs re-run to the same values - safe to repeat.
-- Onda 2 (2026-12-03): make the measured cost in USD trustworthy enough to quote
-- a cost-per-finding number (auditoria delta 6 / plan Task 8 step 7).
--
-- DeepSeek V4.1 Flash (profile 'workhorse-deepseek'): the session anchor keeps
-- the RESALE prices actually paid ($0.28/$1.10 per Mtok, spec 2026-12-02 sec.5
-- decision 2 - "mantida"); only the cached-read column gets the official-list
-- value ($0.006/M, same spec line 82). cache_write has no researched anchor:
-- left at 0 (non-NULL on purpose - a NULL would flip the ledger row to
-- priced=false and zero every cost for the profile).
UPDATE llm_profiles
   SET price_input_per_m = 0.28,
       price_output_per_m = 1.10,
       price_cache_read_per_m = 0.006,
       price_cache_write_per_m = 0
 WHERE model = 'deepseek-flash';

-- Sibling pin target 'sonnet-credit' (model claude-sonnet-5, onda 1): mirror the
-- claude-sonnet tier prices of id=3 (sonnet-workhorse) - 3/15/0.30/3.75 per M.
-- All four columns must be non-NULL for the cost ledger to bill the row.
UPDATE llm_profiles
   SET price_input_per_m = 3.00,
       price_output_per_m = 15.00,
       price_cache_read_per_m = 0.30,
       price_cache_write_per_m = 3.75
 WHERE name = 'sonnet-credit';

-- Rollback if ever needed:
-- UPDATE llm_profiles SET price_input_per_m=0, price_output_per_m=0,
--     price_cache_read_per_m=0, price_cache_write_per_m=0
--  WHERE model='deepseek-flash' OR name='sonnet-credit';

-- Post-check (informational): both rows must now be fully priced.
SELECT id, name, model,
       price_input_per_m, price_output_per_m,
       price_cache_read_per_m, price_cache_write_per_m
FROM llm_profiles
WHERE model = 'deepseek-flash' OR name = 'sonnet-credit'
ORDER BY id;
