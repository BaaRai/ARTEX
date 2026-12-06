-- 0033: dead index drop (audit M2).
-- idx_activity_tool_result_lookup: partial btree (tool_use_id) INCLUDE(is_error)
-- WHERE kind='tool_result' — measured 0 index scans over the observation window
-- while costing 3MB and write amplification on one of the hottest tables.
-- Recreate by hand if a tool-result lookup pattern ever appears:
--   CREATE INDEX idx_activity_tool_result_lookup ON activity(tool_use_id)
--     INCLUDE (is_error) WHERE kind = 'tool_result';
DROP INDEX IF EXISTS idx_activity_tool_result_lookup;