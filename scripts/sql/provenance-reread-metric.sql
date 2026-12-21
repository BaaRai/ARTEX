-- Provenance re-read metric. One SELECT, no writes (runs under
-- default_transaction_read_only=on). Usage:
--   psql -v exps='{22,23,24,25}' -f scripts/sql/provenance-reread-metric.sql
-- exps is a Postgres bigint[] of exploration ids (a task's exploration_id).
--
-- Structural definition; no wording of any summary is involved:
--   evidence line  the first non-blank line of a fact's payload.evidence, >= 12 chars
--   re-read intent an intent I that ran an OBSERVED tool_result (a tool_result of a
--                  tool outside the ARTEX knowledge-tool list, an ExecuteExtraTool
--                  result attributed to its inner tools: any "tool_name" value in its
--                  input in the list excludes it) holding the evidence line of
--                  a fact that a DIFFERENT intent recorded before I's first activity.
--                  I went back to a line the task already holds.
--   refused re-read intent  a re-read intent that yielded a fact the server stored
--                  as unverified with the "appears in the input of an earlier tool
--                  call" note.
--   echo_refused_facts / first_input_was_record_fact  facts stored with that note, and
--                  those whose first earlier tool input holding the line was record_fact.
--   would_accept_new_rule  counterfactual on the stored rows: echo-refused facts whose
--                  intent holds an observed result with the line, recorded no later than
--                  the fact, that the primary rule of db.ToolResultActivityContainingEvidence
--                  would accept. Approximation: first evidence line only, plain-text match.
-- Differs from the summary-keyword count ("re-check", "re-quote"): it does not depend on
-- what the model wrote, so it counts an unlabelled re-read and skips a "re-check" of a line
-- the task never recorded. KEEP the tool list in step with db.KnowledgeToolNames.
\set ON_ERROR_STOP on
\pset pager off

WITH tr AS (
  SELECT a.id, a.exploration_id, a.node_id, a.created_at, a.detail,
         (CASE WHEN a.tool IS NULL OR a.tool='ExecuteExtraTool' THEN COALESCE(
    (SELECT ARRAY(SELECT regexp_replace(m[1], '^mcp__.*__', '')
                    FROM regexp_matches(u.detail, '"tool_name"\s*:\s*"([^"]+)"', 'g') AS m)
       FROM activity u
      WHERE u.exploration_id=a.exploration_id AND u.kind='tool_use'
        AND COALESCE(a.tool_use_id,'')<>'' AND u.tool_use_id=a.tool_use_id
      ORDER BY u.id DESC LIMIT 1), ARRAY[]::text[])
  ELSE ARRAY[regexp_replace(a.tool, '^mcp__.*__', '')] END) AS eff_tools
  FROM activity a
  WHERE a.exploration_id = ANY(:'exps'::bigint[]) AND a.kind='tool_result'
), obs AS (
  SELECT * FROM tr
  WHERE NOT (eff_tools && ARRAY['add_company_scope','add_hint','add_intent','add_task_scope','expand_digest',
    'get_intent_context','get_worker_output','get_worker_trace','goal_met','graph_overview','insert_assets',
    'kill_work','knowledge_lookup','lease_status','list_assets','list_companies','list_facts','list_findings',
    'list_goals','list_planning_continuations','list_task_credentials','list_untested_assets','list_worker_traces',
    'network_access','node_detail','prove_goal','record_capability','record_coverage','record_fact',
    'report_finding','report_planning_wait','save_task_credential','search_all_worker_traces','set_constraints',
    'set_goals','steer_work','task_brief','upsert_hypothesis','wait_for_lease']::text[])
), facts AS (
  SELECT n.id, n.exploration_id, n.created_at,
         btrim(split_part(btrim(COALESCE(n.payload->>'evidence','')), E'\n', 1)) AS line,
         COALESCE(n.payload->>'provenance_note','') LIKE 'the quoted tool output also appears in the input of an earlier tool call%' AS echo_refused,
         (SELECT e.src_id FROM exploration_edges e WHERE e.dst_id=n.id AND e.rel='yields' ORDER BY e.src_id LIMIT 1) AS intent_id
  FROM exploration_nodes n
  WHERE n.kind='fact' AND n.exploration_id = ANY(:'exps'::bigint[])
), rereads AS (
  SELECT i.exploration_id, i.id AS intent_id,
         COALESCE(bool_or(f2.echo_refused), false) AS refused
  FROM exploration_nodes i
  JOIN LATERAL (SELECT min(created_at) AS t0 FROM activity WHERE node_id = i.id) f0 ON f0.t0 IS NOT NULL
  JOIN facts f ON f.exploration_id = i.exploration_id AND char_length(f.line) >= 12
              AND f.intent_id IS DISTINCT FROM i.id AND f.created_at < f0.t0
              AND EXISTS (SELECT 1 FROM obs o WHERE o.node_id = i.id AND strpos(COALESCE(o.detail,''), f.line) > 0)
  LEFT JOIN facts f2 ON f2.intent_id = i.id
  WHERE i.kind='intent' AND i.exploration_id = ANY(:'exps'::bigint[])
  GROUP BY i.exploration_id, i.id
), echo AS (
  SELECT f.exploration_id, f.id, f.line, f.created_at, f.intent_id,
         (SELECT u.tool FROM activity u WHERE u.exploration_id = f.exploration_id AND u.kind='tool_use'
            AND strpos(COALESCE(u.detail,''), f.line) > 0 ORDER BY u.id LIMIT 1) AS first_tool,
         EXISTS (
           SELECT 1 FROM obs r
           WHERE r.node_id = f.intent_id AND r.created_at <= f.created_at
             AND strpos(COALESCE(r.detail,''), f.line) > 0
             AND NOT EXISTS (SELECT 1 FROM activity u WHERE u.exploration_id=f.exploration_id AND u.kind='tool_use'
                               AND u.tool <> 'record_fact' AND u.id < r.id AND strpos(COALESCE(u.detail,''), f.line) > 0)
             AND NOT EXISTS (SELECT 1 FROM activity u WHERE u.exploration_id=f.exploration_id AND u.kind='tool_use'
                               AND u.tool = 'record_fact' AND u.id < r.id AND strpos(COALESCE(u.detail,''), f.line) > 0
                               AND NOT (
                                 (SELECT min(o.id) FROM obs o WHERE o.exploration_id=f.exploration_id AND strpos(COALESCE(o.detail,''), f.line) > 0) < u.id
                                 AND NOT EXISTS (SELECT 1 FROM activity w WHERE w.exploration_id=f.exploration_id AND w.kind='tool_use'
                                                   AND w.tool <> 'record_fact' AND strpos(COALESCE(w.detail,''), f.line) > 0
                                                   AND w.id < (SELECT min(o.id) FROM obs o WHERE o.exploration_id=f.exploration_id AND strpos(COALESCE(o.detail,''), f.line) > 0))))
         ) AS accepted
  FROM facts f WHERE f.echo_refused AND char_length(f.line) >= 12
)
SELECT x.id AS exploration_id,
       (SELECT count(*) FROM exploration_nodes WHERE exploration_id=x.id AND kind='intent') AS intents,
       (SELECT count(*) FROM rereads r WHERE r.exploration_id=x.id) AS reread_intents,
       (SELECT count(*) FROM rereads r WHERE r.exploration_id=x.id AND r.refused) AS reread_intents_refused,
       (SELECT count(*) FROM echo e WHERE e.exploration_id=x.id) AS echo_refused_facts,
       (SELECT count(*) FROM echo e WHERE e.exploration_id=x.id AND e.first_tool='record_fact') AS first_input_was_record_fact,
       (SELECT count(*) FROM echo e WHERE e.exploration_id=x.id AND e.accepted) AS would_accept_new_rule
FROM unnest(:'exps'::bigint[]) AS x(id)
ORDER BY x.id;
