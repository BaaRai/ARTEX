-- A recorded OOB activity can be consumed by only one finding. The durable
-- server-owned claim survives later report downgrades. No FK is used: a deleted
-- finding's numeric ID remains a tombstone until the activity itself is removed.
ALTER TABLE activity ADD COLUMN IF NOT EXISTS verification_finding_id BIGINT;
