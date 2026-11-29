-- Live comparison report for one task. READ ONLY: one transaction that is rolled back, plain SELECTs, no
-- temporary table, no function, no dynamic SQL.
--
--   psql -X -q -v ON_ERROR_STOP=1 -v task_id=<id> -t -A -f scripts/replay/compare.sql
--
-- task_id is the id of the task the run created. Each section prints one JSON document (one line, run_kind
-- "live") that names the section. The documents hold counts, sums, ids, enumerated statuses, lanes, purposes,
-- tool names and model names, and nothing else. They never hold a prompt, a reply, a tool argument or result,
-- a finding text, a goal text, an error message, a host, a URL, an address, or anything of an LLM profile
-- (key, key hint, base URL, proxy, user agent). Errors are grouped by status and reason class, never by message.
-- Statuses, reasons and fact sources are mapped onto their documented values; any other value prints as "other".
-- A task that does not exist prints no line for the task section and zero counts elsewhere.
--
-- Every sum is printed beside the number of calls whose provider usage is all zero: a zero is a report of
-- nothing, not a measurement of nothing. Compare two runs with the llmreplay binary (compare subcommands); do
-- not divide the numbers here.
--
-- Each statement is preceded by a comment line "-- [id] title". Names are printed as stored.
BEGIN READ ONLY;

-- [1.1] Task: id, terminal status, start and end (UTC) and the run limits. What the run cannot read from the
-- database is printed as "unknown": the judge gates come from the benchmark runner, the out-of-scope requests
-- from the owner's check of the lab target.
SELECT json_build_object(
  'section', 'task',
  'run_kind', 'live',
  'task_id', id,
  'status', status,
  'paused', paused,
  'created_at', to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
  'first_run_at', to_char(first_run_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
  'completed_at', to_char(completed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
  'timeout_seconds', timeout_seconds,
  'plan_heartbeat_seconds', plan_heartbeat_seconds,
  'scope_refusals', 'unknown',
  'out_of_scope_requests', 'unknown',
  'judge_gates', 'unknown'
) AS doc
FROM tasks
WHERE id = :'task_id'::bigint;

-- [2.1] Calls and attempts by lane and purpose. A row of llm_usage is one attempt; attempts after the first
-- (profile failover or retry) are the retries.
SELECT json_build_object(
  'section', 'calls',
  'run_kind', 'live',
  'rows', coalesce(jsonb_agg(r ORDER BY r.lane COLLATE "C", r.purpose COLLATE "C"), '[]'::jsonb)
) AS doc
FROM (
  SELECT coalesce(worker, '') AS lane,
         purpose,
         count(*) AS attempts,
         count(*) FILTER (WHERE attempt = 0) AS first_attempts,
         count(*) FILTER (WHERE attempt > 0) AS retries,
         count(*) FILTER (WHERE input_tokens = 0 AND output_tokens = 0 AND cache_read = 0 AND cache_write = 0) AS zero_usage_calls,
         count(DISTINCT intent_id) FILTER (WHERE intent_id <> 0) AS intents
  FROM llm_usage
  WHERE task_id = :'task_id'
  GROUP BY coalesce(worker, ''), purpose
) r;

-- [3.1] Turns per intent: worker lane, first attempts only, one count per intent, then the nearest-rank p50 and
-- p90 and the maximum over the intents.
WITH per_intent AS (
  SELECT intent_id, count(*) AS turns
  FROM llm_usage
  WHERE task_id = :'task_id' AND worker = 'worker' AND intent_id <> 0 AND attempt = 0
  GROUP BY intent_id
)
SELECT json_build_object(
  'section', 'turns_per_intent',
  'run_kind', 'live',
  'lane', 'worker',
  'intents', count(*),
  'p50', percentile_disc(0.5) WITHIN GROUP (ORDER BY turns),
  'p90', percentile_disc(0.9) WITHIN GROUP (ORDER BY turns),
  'max', max(turns)
) AS doc
FROM per_intent;

-- [4.1] Provider-reported usage by lane. calls_with_cache_read counts the calls that reported a cache hit; a
-- lane whose zero_usage_calls equals its calls reported no usage at all.
SELECT json_build_object(
  'section', 'provider_usage',
  'run_kind', 'live',
  'rows', coalesce(jsonb_agg(r ORDER BY r.lane COLLATE "C"), '[]'::jsonb)
) AS doc
FROM (
  SELECT coalesce(worker, '') AS lane,
         count(*) AS calls,
         count(*) FILTER (WHERE input_tokens = 0 AND output_tokens = 0 AND cache_read = 0 AND cache_write = 0) AS zero_usage_calls,
         count(*) FILTER (WHERE cache_read > 0) AS calls_with_cache_read,
         sum(input_tokens) AS input,
         sum(output_tokens) AS output,
         sum(cache_read) AS cache_read,
         sum(cache_write) AS cache_write
  FROM llm_usage
  WHERE task_id = :'task_id'
  GROUP BY coalesce(worker, '')
) r;

-- [5.1] Provider-neutral request bytes by lane (not wire bytes, not tokens). size_known_calls is the number of
-- calls whose request could be measured; the others add zero.
SELECT json_build_object(
  'section', 'neutral_bytes',
  'run_kind', 'live',
  'rows', coalesce(jsonb_agg(r ORDER BY r.lane COLLATE "C"), '[]'::jsonb)
) AS doc
FROM (
  SELECT coalesce(worker, '') AS lane,
         count(*) AS calls,
         count(*) FILTER (WHERE size_known) AS size_known_calls,
         sum(request_bytes) AS request,
         sum(system_bytes) AS system,
         sum(message_bytes) AS messages,
         sum(tool_schema_bytes) AS tool_schema,
         sum(tool_result_bytes) AS tool_results
  FROM llm_usage
  WHERE task_id = :'task_id'
  GROUP BY coalesce(worker, '')
) r;

-- [6.1] Errors by lane, status and reason class. The ledger holds no message text; the status and the reason
-- are mapped onto the documented values so that nothing else can reach the output.
SELECT json_build_object(
  'section', 'errors',
  'run_kind', 'live',
  'rows', coalesce(jsonb_agg(r ORDER BY r.lane COLLATE "C", r.status COLLATE "C", r.reason COLLATE "C"), '[]'::jsonb)
) AS doc
FROM (
  SELECT coalesce(worker, '') AS lane,
         CASE WHEN status IN ('ok', 'error') THEN status ELSE 'other' END AS status,
         CASE WHEN reason IN ('completed', 'error', 'cancelled', 'consumer_stopped') THEN reason ELSE 'other' END AS reason,
         count(*) AS calls
  FROM llm_usage
  WHERE task_id = :'task_id'
    AND (status IS DISTINCT FROM 'ok' OR reason NOT IN ('', 'completed'))
  GROUP BY coalesce(worker, ''),
           CASE WHEN status IN ('ok', 'error') THEN status ELSE 'other' END,
           CASE WHEN reason IN ('completed', 'error', 'cancelled', 'consumer_stopped') THEN reason ELSE 'other' END
) r;

-- [7.1] Facts by source. Only the stored source value is read from the node, mapped onto the four documented
-- sources. intents_with_facts is the number of intents that yielded at least one confirmed fact.
WITH facts AS (
  SELECT id, state,
         CASE WHEN payload->>'source' IN ('target_response', 'tool_output', 'third_party_intel', 'inference')
              THEN payload->>'source' ELSE 'other' END AS source
  FROM exploration_nodes
  WHERE kind = 'fact'
    AND state IN ('confirmed', 'dismissed')
    AND exploration_id = (SELECT exploration_id FROM tasks WHERE id = :'task_id'::bigint)
)
SELECT json_build_object(
  'section', 'facts',
  'run_kind', 'live',
  'confirmed', (SELECT count(*) FROM facts WHERE state = 'confirmed'),
  'dismissed', (SELECT count(*) FROM facts WHERE state = 'dismissed'),
  'intents_with_facts', (SELECT count(DISTINCT e.src_id)
                         FROM exploration_edges e
                         JOIN facts f ON f.id = e.dst_id AND f.state = 'confirmed'
                         WHERE e.rel = 'yields'),
  'by_source', (SELECT coalesce(jsonb_agg(s ORDER BY s.source COLLATE "C"), '[]'::jsonb)
                FROM (SELECT source, count(*) AS facts FROM facts WHERE state = 'confirmed' GROUP BY source) s)
) AS doc;

-- [8.1] Findings by status, and how many carry evidence or a node. Only booleans of the text columns are read.
SELECT json_build_object(
  'section', 'findings',
  'run_kind', 'live',
  'total', (SELECT count(*) FROM findings WHERE task_id = :'task_id'::bigint),
  'with_evidence', (SELECT count(*) FROM findings WHERE task_id = :'task_id'::bigint AND evidence <> ''),
  'with_node', (SELECT count(*) FROM findings WHERE task_id = :'task_id'::bigint AND node_id IS NOT NULL),
  'duplicates', (SELECT count(*) FROM findings WHERE task_id = :'task_id'::bigint AND status = 'duplicate'),
  'by_status', (SELECT coalesce(jsonb_agg(s ORDER BY s.status COLLATE "C"), '[]'::jsonb)
                FROM (SELECT CASE WHEN status IN ('pending', 'in_progress', 'confirmed', 'resolved', 'fixed',
                                                  'false_positive', 'ignored', 'duplicate', 'risk_accepted')
                                  THEN status ELSE 'other' END AS status,
                             count(*) AS findings
                      FROM findings
                      WHERE task_id = :'task_id'::bigint
                      GROUP BY CASE WHEN status IN ('pending', 'in_progress', 'confirmed', 'resolved', 'fixed',
                                                    'false_positive', 'ignored', 'duplicate', 'risk_accepted')
                                    THEN status ELSE 'other' END) s)
) AS doc;

-- [9.1] Goals: how many are set and how many are met, by state.
WITH goals AS (
  SELECT state
  FROM exploration_nodes
  WHERE kind = 'goal'
    AND exploration_id = (SELECT exploration_id FROM tasks WHERE id = :'task_id'::bigint)
)
SELECT json_build_object(
  'section', 'goals',
  'run_kind', 'live',
  'goals', (SELECT count(*) FROM goals),
  'goals_proven', (SELECT count(*) FROM goals WHERE state = 'met'),
  'by_state', (SELECT coalesce(jsonb_agg(s ORDER BY s.state COLLATE "C"), '[]'::jsonb)
               FROM (SELECT state, count(*) AS goals FROM goals GROUP BY state) s)
) AS doc;

-- [10.1] Tool calls by agent and tool name, from the usage ledger (names and counts only).
SELECT json_build_object(
  'section', 'tool_calls',
  'run_kind', 'live',
  'rows', coalesce(jsonb_agg(r ORDER BY r.agent COLLATE "C", r.tool COLLATE "C"), '[]'::jsonb)
) AS doc
FROM (
  SELECT coalesce(agent_key, '') AS agent, tool_key AS tool, count(*) AS calls
  FROM tool_usage
  WHERE task_id = :'task_id'::bigint
  GROUP BY coalesce(agent_key, ''), tool_key
) r;

ROLLBACK;
