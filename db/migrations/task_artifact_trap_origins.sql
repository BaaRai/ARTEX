-- depends-on: task_traps
-- depends-on: task_artifact_traps
-- Migration: a digest can be contributed by an explicit trap fact, a report_trap, or
-- both. Keep those origins separately so clearing one contribution cannot
-- remove a block still owned by the other, even after the fact node is deleted.
ALTER TABLE task_artifact_traps
    ADD COLUMN IF NOT EXISTS fact_origin BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS report_origin BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE task_artifact_traps t
   SET fact_origin = t.fact_id IS NOT NULL OR NOT EXISTS (
       SELECT 1 FROM task_traps r WHERE r.task_id=t.task_id AND r.artifact_hash=t.sha256
   ),
       report_origin = EXISTS (
       SELECT 1 FROM task_traps r WHERE r.task_id=t.task_id AND r.artifact_hash=t.sha256
   );
