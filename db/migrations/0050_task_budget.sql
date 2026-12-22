-- Per-task run budget: a token and turn cap configured per task, instead of only
-- the process-wide ARTEX_TASK_BUDGET_* env vars. 0 keeps the dimension unlimited
-- (matching agent.NewBudget), so existing tasks are unaffected. When set, the
-- engine builds the task's BudgetLedger from these values in place of the env
-- default and settles the task through the existing forced wrap-up once the
-- budget can no longer afford another planner+worker cycle.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS budget_tokens BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS budget_turns  BIGINT NOT NULL DEFAULT 0;
