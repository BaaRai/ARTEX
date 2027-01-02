-- Operator-declined scope rows persist so agent re-adds cannot resurrect the
-- approval prompt. Declined rows grant nothing (approved_by_operator=false).
-- Renumbered from the original 0036: upstream 0036 is llm_profile_extra_body
-- and the highest applied number on main is 0050.
ALTER TABLE task_scope DROP CONSTRAINT IF EXISTS task_scope_source_check;
ALTER TABLE task_scope ADD CONSTRAINT task_scope_source_check
  CHECK (source IN ('auto','agent','manual','turbo','declined'));
