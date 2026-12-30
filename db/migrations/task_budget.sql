-- Per-task run budget: a token and turn cap configured per task, on top of the
-- process-wide ARTEX_TASK_BUDGET_* env vars.
-- Zero inherits the server limit. A positive value can only lower it.
-- Existing tasks get 0 and are unaffected. The engine builds the task's
-- BudgetLedger from the lower of the two and settles the task through the
-- existing forced wrap-up once the budget can no longer afford another
-- planner+worker cycle.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS budget_tokens BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS budget_turns  BIGINT NOT NULL DEFAULT 0;
