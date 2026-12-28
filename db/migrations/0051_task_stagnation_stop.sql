-- Stagnation stop (issue #2055): a per-task brake beside tasks.timeout_seconds.
-- A task that has stopped producing findings can keep running for tens of hours
-- after its last one, so the operator can stop it on quiet time, on input tokens
-- spent since the last finding, or on both. Off by default: the issue's own
-- measurements show that a long silence is often followed by real findings, so
-- this is a choice each task makes, never a house default.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS stagnation_stop BOOLEAN NOT NULL DEFAULT false;
-- Quiet minutes with no new finding; 0 = this threshold is not used.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS stagnation_quiet_minutes INTEGER NOT NULL DEFAULT 0;
-- Input tokens spent since the last new finding; 0 = this threshold is not used.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS stagnation_max_input_tokens BIGINT NOT NULL DEFAULT 0;
-- When the stagnation stop ended the task, so the UI can say why it stopped.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS stagnation_stopped_at TIMESTAMPTZ;
