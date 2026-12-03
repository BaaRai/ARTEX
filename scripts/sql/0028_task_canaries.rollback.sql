-- Rollback for db/migrations/0028_task_canaries.sql (reverse of each step).
-- Removes the canary hooks first so no live hook references the table we drop.
DELETE FROM traffic_tamper_hook_versions
 WHERE hook_id IN (SELECT id FROM traffic_tamper_hooks WHERE name LIKE 'canary-task-%');
DELETE FROM traffic_tamper_hooks WHERE name LIKE 'canary-task-%';
ALTER TABLE findings DROP COLUMN IF EXISTS canary_matched;
DROP TABLE IF EXISTS task_canaries;
