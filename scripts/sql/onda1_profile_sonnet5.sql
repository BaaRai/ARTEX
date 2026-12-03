-- PostgreSQL 16; run against the intended ARTEX database/schema.
-- Standalone data seed: autocommit ON. Do not wrap in BEGIN or use psql -1.
-- Idempotent: ON CONFLICT (name) DO NOTHING — safe to re-run.
-- Onda 1 (2026-12-03): profile 'sonnet-credit' -> model claude-sonnet-5.
-- Sibling of id=5 (workhorse-s46): same rates, window, headers and auth.
-- pool_exclude=true on purpose: it must NOT enter the llmpool failover chain;
-- it exists only as an explicit pin target (task/profile chain) and as the
-- refusal-ladder target for the no-token + offensive matrix cell.
-- Rollback if ever needed: DELETE FROM llm_profiles WHERE name = 'sonnet-credit';
INSERT INTO llm_profiles(name, format, base_url, proxy, model, api_key, api_key_hint,
    rate_per_second, rate_per_minute, context_window_k, reasoning_effort, priority,
    pool_exclude, thinking_type, streaming, max_tokens, max_tokens_field,
    session_header_key, user_agent)
SELECT 'sonnet-credit','anthropic',NULLIF(base_url,''),NULLIF(proxy,''),'claude-sonnet-5',
    api_key, api_key_hint, rate_per_second, rate_per_minute, context_window_k,
    reasoning_effort, priority, true, thinking_type, streaming, max_tokens,
    max_tokens_field, session_header_key, user_agent
FROM llm_profiles WHERE id = 5
ON CONFLICT (name) DO NOTHING;

-- Post-check (informational): the row must mirror id=5 except name/model/pool_exclude.
SELECT id, name, model, pool_exclude, priority, context_window_k
FROM llm_profiles WHERE name = 'sonnet-credit';
