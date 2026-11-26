-- Budget report: candidate limits evaluated on existing llm_usage history. READ ONLY: one transaction that
-- is rolled back, plain SELECT and WITH statements, no temporary table, no function, no dynamic SQL.
--
--   psql -v ON_ERROR_STOP=1 \
--        -v t0='2026-11-01 00:00:00+00' \
--        -v task_tokens=2000000 -v task_calls=200 -v task_cost=5 \
--        -v intent_tokens=500000 -v intent_calls=60 \
--        -f scripts/budget/report.sql
--
-- t0 is the start of the window; every query reads llm_usage from t0 on and ignores rows without a task id.
-- The five other variables are the candidate limits; 0 means unlimited (that limit is never crossed). A
-- variable that is not set makes psql stop with a syntax error, which is the intended behaviour.
-- Candidate limits are compared with >= (the call that reaches the limit counts as crossing it).
--
-- Units. tokens = input_tokens + output_tokens. The cache buckets (cache_read, cache_write) are subsets of the
-- input tokens: they are shown in their own columns and never added to tokens. cost_eur is computed from the
-- llm_profiles prices (per million tokens) with the dashboard rule: the fresh share of the input is
-- max(0, input - cache_read - cache_write) per call. A call whose cost cannot be computed (no profile of that
-- name, all prices zero, or a cache bucket used while its price is zero) adds nothing to cost_eur and is
-- counted in cost_unknown_calls; cost_eur is NULL when no call of the group has a known cost. Archived tasks
-- have no rows here. Tool calls are not stored in llm_usage and are not part of this report. llm_seconds is
-- the sum of latency_ms; span_seconds is the time between the first and the last call.
-- Rows are read as stored: an older database has intent_id 0 and round_no 0 on all rows written before the
-- columns existed, which shows as intent 0, round 0.
BEGIN READ ONLY;

-- [0.1] Coverage and data quality of the window (UTC).
SELECT count(*) AS rows_in_window,
       count(*) FILTER (WHERE coalesce(task_id, '') <> '') AS rows_with_task,
       count(DISTINCT task_id) FILTER (WHERE coalesce(task_id, '') <> '') AS tasks,
       count(*) FILTER (WHERE coalesce(task_id, '') <> '' AND coalesce(intent_id, 0) = 0) AS rows_intent_0,
       count(*) FILTER (WHERE coalesce(task_id, '') <> '' AND coalesce(round_no, 0) = 0) AS rows_round_0,
       count(*) FILTER (WHERE coalesce(task_id, '') <> '' AND status IS DISTINCT FROM 'ok') AS rows_not_ok,
       count(*) FILTER (WHERE coalesce(task_id, '') <> '' AND NOT EXISTS (
           SELECT 1 FROM llm_profiles p
           WHERE p.name = u.profile_name
             AND coalesce(p.price_input_per_m, 0) + coalesce(p.price_output_per_m, 0)
               + coalesce(p.price_cache_read_per_m, 0) + coalesce(p.price_cache_write_per_m, 0) > 0
             AND (u.cache_read = 0 OR coalesce(p.price_cache_read_per_m, 0) > 0)
             AND (u.cache_write = 0 OR coalesce(p.price_cache_write_per_m, 0) > 0)
       )) AS rows_cost_unknown,
       to_char(min(ts) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS first_row_utc,
       to_char(max(ts) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS last_row_utc
FROM llm_usage u
WHERE ts >= :'t0';

-- [1.1] Spend per task, with the task-level candidate limits (a column is true when the limit was reached).
WITH u AS (
  SELECT x.*, c.cost
  FROM (SELECT task_id, coalesce(intent_id, 0) AS intent_id, coalesce(round_no, 0) AS round_no,
               input_tokens, output_tokens, cache_read, cache_write, coalesce(latency_ms, 0) AS latency_ms, ts, profile_name
        FROM llm_usage WHERE ts >= :'t0' AND coalesce(task_id, '') <> '') x
  LEFT JOIN LATERAL (
    SELECT (greatest(0, x.input_tokens - x.cache_read - x.cache_write) * coalesce(p.price_input_per_m, 0)
          + x.output_tokens * coalesce(p.price_output_per_m, 0)
          + x.cache_read * coalesce(p.price_cache_read_per_m, 0)
          + x.cache_write * coalesce(p.price_cache_write_per_m, 0)) / 1000000.0 AS cost
    FROM llm_profiles p
    WHERE p.name = x.profile_name
      AND coalesce(p.price_input_per_m, 0) + coalesce(p.price_output_per_m, 0)
        + coalesce(p.price_cache_read_per_m, 0) + coalesce(p.price_cache_write_per_m, 0) > 0
      AND (x.cache_read = 0 OR coalesce(p.price_cache_read_per_m, 0) > 0)
      AND (x.cache_write = 0 OR coalesce(p.price_cache_write_per_m, 0) > 0)
  ) c ON true
), g AS (
  SELECT task_id,
         count(*) AS llm_calls,
         sum(input_tokens + output_tokens) AS tokens,
         sum(input_tokens) AS input_tokens,
         sum(output_tokens) AS output_tokens,
         sum(cache_read) AS cache_read,
         sum(cache_write) AS cache_write,
         round(sum(cost), 6) AS cost_eur,
         count(*) FILTER (WHERE cost IS NULL) AS cost_unknown_calls,
         round(sum(latency_ms) / 1000.0, 1) AS llm_seconds,
         round(extract(epoch FROM max(ts) - min(ts))::numeric, 1) AS span_seconds
  FROM u
  GROUP BY task_id
)
SELECT task_id, llm_calls, tokens, input_tokens, output_tokens, cache_read, cache_write, cost_eur,
       cost_unknown_calls, llm_seconds, span_seconds,
       (:'task_tokens'::numeric > 0 AND tokens >= :'task_tokens'::numeric) AS crossed_tokens,
       (:'task_calls'::numeric > 0 AND llm_calls >= :'task_calls'::numeric) AS crossed_calls,
       coalesce(:'task_cost'::numeric > 0 AND cost_eur >= :'task_cost'::numeric, false) AS crossed_cost
FROM g
ORDER BY tokens DESC, task_id COLLATE "C";

-- [1.2] Spend per task and intent, with the intent-level candidate limits. Intent 0 is every call that carries no intent id.
WITH u AS (
  SELECT x.*, c.cost
  FROM (SELECT task_id, coalesce(intent_id, 0) AS intent_id, coalesce(round_no, 0) AS round_no,
               input_tokens, output_tokens, cache_read, cache_write, coalesce(latency_ms, 0) AS latency_ms, ts, profile_name
        FROM llm_usage WHERE ts >= :'t0' AND coalesce(task_id, '') <> '') x
  LEFT JOIN LATERAL (
    SELECT (greatest(0, x.input_tokens - x.cache_read - x.cache_write) * coalesce(p.price_input_per_m, 0)
          + x.output_tokens * coalesce(p.price_output_per_m, 0)
          + x.cache_read * coalesce(p.price_cache_read_per_m, 0)
          + x.cache_write * coalesce(p.price_cache_write_per_m, 0)) / 1000000.0 AS cost
    FROM llm_profiles p
    WHERE p.name = x.profile_name
      AND coalesce(p.price_input_per_m, 0) + coalesce(p.price_output_per_m, 0)
        + coalesce(p.price_cache_read_per_m, 0) + coalesce(p.price_cache_write_per_m, 0) > 0
      AND (x.cache_read = 0 OR coalesce(p.price_cache_read_per_m, 0) > 0)
      AND (x.cache_write = 0 OR coalesce(p.price_cache_write_per_m, 0) > 0)
  ) c ON true
)
SELECT task_id, intent_id,
       count(*) AS llm_calls,
       sum(input_tokens + output_tokens) AS tokens,
       sum(cache_read) AS cache_read,
       sum(cache_write) AS cache_write,
       round(sum(cost), 6) AS cost_eur,
       count(*) FILTER (WHERE cost IS NULL) AS cost_unknown_calls,
       round(sum(latency_ms) / 1000.0, 1) AS llm_seconds,
       (:'intent_tokens'::numeric > 0 AND sum(input_tokens + output_tokens) >= :'intent_tokens'::numeric) AS crossed_tokens,
       (:'intent_calls'::numeric > 0 AND count(*) >= :'intent_calls'::numeric) AS crossed_calls
FROM u
GROUP BY task_id, intent_id
ORDER BY task_id COLLATE "C", intent_id;

-- [1.3] Spend per task, intent and round (round_no 0 = no round number recorded). One row can hold several calls.
WITH u AS (
  SELECT x.*, c.cost
  FROM (SELECT task_id, coalesce(intent_id, 0) AS intent_id, coalesce(round_no, 0) AS round_no,
               input_tokens, output_tokens, cache_read, cache_write, coalesce(latency_ms, 0) AS latency_ms, ts, profile_name
        FROM llm_usage WHERE ts >= :'t0' AND coalesce(task_id, '') <> '') x
  LEFT JOIN LATERAL (
    SELECT (greatest(0, x.input_tokens - x.cache_read - x.cache_write) * coalesce(p.price_input_per_m, 0)
          + x.output_tokens * coalesce(p.price_output_per_m, 0)
          + x.cache_read * coalesce(p.price_cache_read_per_m, 0)
          + x.cache_write * coalesce(p.price_cache_write_per_m, 0)) / 1000000.0 AS cost
    FROM llm_profiles p
    WHERE p.name = x.profile_name
      AND coalesce(p.price_input_per_m, 0) + coalesce(p.price_output_per_m, 0)
        + coalesce(p.price_cache_read_per_m, 0) + coalesce(p.price_cache_write_per_m, 0) > 0
      AND (x.cache_read = 0 OR coalesce(p.price_cache_read_per_m, 0) > 0)
      AND (x.cache_write = 0 OR coalesce(p.price_cache_write_per_m, 0) > 0)
  ) c ON true
)
SELECT task_id, intent_id, round_no,
       count(*) AS llm_calls,
       sum(input_tokens + output_tokens) AS tokens,
       sum(cache_read) AS cache_read,
       sum(cache_write) AS cache_write,
       round(sum(cost), 6) AS cost_eur,
       round(sum(latency_ms) / 1000.0, 1) AS llm_seconds
FROM u
GROUP BY task_id, intent_id, round_no
ORDER BY task_id COLLATE "C", intent_id, round_no;

-- [1.4] Distribution over tasks and over intents: median, 90th percentile and maximum. Use it to choose a candidate limit.
WITH u AS (
  SELECT x.*, c.cost
  FROM (SELECT task_id, coalesce(intent_id, 0) AS intent_id,
               input_tokens, output_tokens, cache_read, cache_write, coalesce(latency_ms, 0) AS latency_ms, profile_name
        FROM llm_usage WHERE ts >= :'t0' AND coalesce(task_id, '') <> '') x
  LEFT JOIN LATERAL (
    SELECT (greatest(0, x.input_tokens - x.cache_read - x.cache_write) * coalesce(p.price_input_per_m, 0)
          + x.output_tokens * coalesce(p.price_output_per_m, 0)
          + x.cache_read * coalesce(p.price_cache_read_per_m, 0)
          + x.cache_write * coalesce(p.price_cache_write_per_m, 0)) / 1000000.0 AS cost
    FROM llm_profiles p
    WHERE p.name = x.profile_name
      AND coalesce(p.price_input_per_m, 0) + coalesce(p.price_output_per_m, 0)
        + coalesce(p.price_cache_read_per_m, 0) + coalesce(p.price_cache_write_per_m, 0) > 0
      AND (x.cache_read = 0 OR coalesce(p.price_cache_read_per_m, 0) > 0)
      AND (x.cache_write = 0 OR coalesce(p.price_cache_write_per_m, 0) > 0)
  ) c ON true
), per AS (
  SELECT 'task' AS level, task_id, 0 AS intent_id, count(*) AS calls, sum(input_tokens + output_tokens) AS tokens,
         sum(cost) AS cost, sum(latency_ms) AS ms
  FROM u GROUP BY task_id
  UNION ALL
  SELECT 'intent', task_id, intent_id, count(*), sum(input_tokens + output_tokens), sum(cost), sum(latency_ms)
  FROM u GROUP BY task_id, intent_id
)
SELECT level,
       count(*) AS n,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY tokens))::numeric, 0) AS tokens_p50,
       round((percentile_cont(0.9) WITHIN GROUP (ORDER BY tokens))::numeric, 0) AS tokens_p90,
       max(tokens) AS tokens_max,
       max(calls) AS calls_max,
       round(max(cost), 6) AS cost_eur_max,
       round(max(ms) / 1000.0, 1) AS seconds_max
FROM per
GROUP BY level
ORDER BY level COLLATE "C";

-- [1.5] Would-stop point: for each candidate limit that was reached, the call (in time order, ties by row id) at which
-- the running total first reached it, the total at that call, and what was spent after it (calls and tokens).
-- The cost line counts a call of unknown cost as zero. The call number is counted inside the task or the intent.
-- facts_after, findings_after and assets_after are counts only (no content column is read): the exploration nodes of
-- kind fact (any state), the findings and the assets that belong to the task and were created strictly after the
-- time of the would-stop call. They are counted for the whole task, also on an intent row. The task is matched by
-- tasks.id as text (llm_usage.task_id is text), so a task id without a task row, for example a deleted task, gives
-- 0. An asset belongs to the task when the task id is in assets.task_ids; its created_at is the time the asset was
-- first stored, so an asset that an earlier task found first is not counted as created after the stop.
WITH u AS (
  SELECT x.*, coalesce(c.cost, 0) AS cost
  FROM (SELECT id, task_id, coalesce(intent_id, 0) AS intent_id, ts,
               input_tokens, output_tokens, cache_read, cache_write, profile_name
        FROM llm_usage WHERE ts >= :'t0' AND coalesce(task_id, '') <> '') x
  LEFT JOIN LATERAL (
    SELECT (greatest(0, x.input_tokens - x.cache_read - x.cache_write) * coalesce(p.price_input_per_m, 0)
          + x.output_tokens * coalesce(p.price_output_per_m, 0)
          + x.cache_read * coalesce(p.price_cache_read_per_m, 0)
          + x.cache_write * coalesce(p.price_cache_write_per_m, 0)) / 1000000.0 AS cost
    FROM llm_profiles p
    WHERE p.name = x.profile_name
      AND coalesce(p.price_input_per_m, 0) + coalesce(p.price_output_per_m, 0)
        + coalesce(p.price_cache_read_per_m, 0) + coalesce(p.price_cache_write_per_m, 0) > 0
      AND (x.cache_read = 0 OR coalesce(p.price_cache_read_per_m, 0) > 0)
      AND (x.cache_write = 0 OR coalesce(p.price_cache_write_per_m, 0) > 0)
  ) c ON true
), w AS (
  SELECT 'task' AS level, task_id, NULL::bigint AS intent_id, ts, input_tokens + output_tokens AS tk, cost,
         row_number() OVER o AS n,
         sum(input_tokens + output_tokens) OVER o AS cum_tokens,
         sum(cost) OVER o AS cum_cost,
         sum(input_tokens + output_tokens) OVER (PARTITION BY task_id) AS all_tokens,
         count(*) OVER (PARTITION BY task_id) AS all_calls
  FROM u
  WINDOW o AS (PARTITION BY task_id ORDER BY ts, id)
  UNION ALL
  SELECT 'intent', task_id, intent_id, ts, input_tokens + output_tokens, cost,
         row_number() OVER o,
         sum(input_tokens + output_tokens) OVER o,
         sum(cost) OVER o,
         sum(input_tokens + output_tokens) OVER (PARTITION BY task_id, intent_id),
         count(*) OVER (PARTITION BY task_id, intent_id)
  FROM u
  WINDOW o AS (PARTITION BY task_id, intent_id ORDER BY ts, id)
), d AS (
  SELECT level, task_id, intent_id, 'tokens' AS dimension, (CASE WHEN level = 'task' THEN :'task_tokens' ELSE :'intent_tokens' END)::numeric AS lim,
         n, ts, cum_tokens::numeric AS spent, all_calls - n AS calls_after, all_tokens - cum_tokens AS tokens_after,
         cum_tokens >= (CASE WHEN level = 'task' THEN :'task_tokens' ELSE :'intent_tokens' END)::numeric AS hit
  FROM w
  UNION ALL
  SELECT level, task_id, intent_id, 'calls', (CASE WHEN level = 'task' THEN :'task_calls' ELSE :'intent_calls' END)::numeric,
         n, ts, n::numeric, all_calls - n, all_tokens - cum_tokens,
         n >= (CASE WHEN level = 'task' THEN :'task_calls' ELSE :'intent_calls' END)::numeric
  FROM w
  UNION ALL
  SELECT level, task_id, intent_id, 'cost_eur', :'task_cost'::numeric,
         n, ts, round(cum_cost, 6), all_calls - n, all_tokens - cum_tokens,
         cum_cost >= :'task_cost'::numeric
  FROM w
  WHERE level = 'task'
), x AS (
  SELECT DISTINCT ON (level, task_id, intent_id, dimension)
         level, task_id, intent_id, dimension,
         lim AS limit_value,
         n AS crossed_at_call,
         ts AS crossed_ts,
         spent AS spent_at_cross,
         calls_after, tokens_after
  FROM d
  WHERE lim > 0 AND hit
  ORDER BY level, task_id, intent_id, dimension, n
)
SELECT level, task_id, intent_id, dimension,
       limit_value,
       crossed_at_call,
       to_char(crossed_ts AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS crossed_at_utc,
       spent_at_cross,
       calls_after, tokens_after,
       (SELECT count(*) FROM tasks tk JOIN exploration_nodes en ON en.exploration_id = tk.exploration_id
        WHERE tk.id::text = x.task_id AND en.kind = 'fact' AND en.created_at > x.crossed_ts) AS facts_after,
       (SELECT count(*) FROM tasks tk JOIN findings f ON f.task_id = tk.id
        WHERE tk.id::text = x.task_id AND f.created_at > x.crossed_ts) AS findings_after,
       (SELECT count(*) FROM tasks tk JOIN assets a ON a.task_ids @> ARRAY[tk.id]
        WHERE tk.id::text = x.task_id AND a.created_at > x.crossed_ts) AS assets_after
FROM x
ORDER BY level, task_id, intent_id, dimension;

ROLLBACK;
