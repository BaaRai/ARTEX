-- Operator-declined scope rows persist so agent re-adds cannot resurrect the
-- approval prompt. Declined rows grant nothing (approved_by_operator=false).
ALTER TABLE task_scope DROP CONSTRAINT IF EXISTS task_scope_source_check;
ALTER TABLE task_scope ADD CONSTRAINT task_scope_source_check
  CHECK (source IN ('auto','agent','manual','declined'));
