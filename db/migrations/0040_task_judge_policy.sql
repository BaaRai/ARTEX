-- Per-task intercept-judge operator policy. When set, the closed-mode judge
-- adjudicates this task's tool calls against THIS text only; the global judge
-- prompt (llm_judge_prompt) never binds a task-bound call. Empty (default) =
-- no policy binds the task's calls. Fixes cross-engagement policy leaks: one
-- engagement's whitelist no longer denies another engagement's commands.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS judge_policy TEXT NOT NULL DEFAULT '';