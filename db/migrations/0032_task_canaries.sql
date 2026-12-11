-- 0028: task_canaries — one random canary token per task, planted into the
-- target's HTML responses by a capture-proxy tampering hook
-- (traffic_tamper_hooks row "canary-task-<id>"). A finding whose text carries
-- its own task's token proves that text was reflected from the live target,
-- not recalled by the model; such findings get findings.canary_matched=true
-- at record time. The hook source embeds the token and is sealed at rest like
-- every other tampering hook source.

CREATE TABLE IF NOT EXISTS task_canaries (
    task_id     BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    token       TEXT NOT NULL,
    hook_id     BIGINT NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE findings ADD COLUMN IF NOT EXISTS canary_matched BOOLEAN NOT NULL DEFAULT false;
