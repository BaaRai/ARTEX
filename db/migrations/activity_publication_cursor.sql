-- The activity stream resumes from a cursor. An activity ID cannot be that
-- cursor: it is taken at insert, and transactions can commit in another order.
-- pub_seq is taken at commit, one transaction at a time per exploration, so a
-- reader that has seen a value has seen, or can see, every lower one.
--
-- Rows stored before this migration keep NULL and use their ID. The sequence
-- starts above every ID given out, deleted rows included, so the cursors that
-- clients already hold stay valid.
ALTER TABLE activity ADD COLUMN IF NOT EXISTS pub_seq BIGINT;
CREATE SEQUENCE IF NOT EXISTS activity_pub_seq OWNED BY activity.pub_seq;
SELECT setval('activity_pub_seq', GREATEST(
    (SELECT MAX(id) FROM activity),
    pg_sequence_last_value(pg_get_serial_sequence('activity', 'id')::regclass),
    (SELECT last_value FROM activity_pub_seq)));
CREATE INDEX IF NOT EXISTS idx_act_published ON activity(exploration_id, (COALESCE(pub_seq, id)));

CREATE OR REPLACE FUNCTION publish_activity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- Held until the commit is visible. 0x41435450 is "ACTP".
    PERFORM pg_advisory_xact_lock(x'41435450'::int, (NEW.exploration_id % 2147483647)::int);
    UPDATE activity SET pub_seq = nextval('activity_pub_seq') WHERE id = NEW.id;
    RETURN NULL;
END $$;

-- Deferred to the commit, so a long transaction does not hold the lock.
DROP TRIGGER IF EXISTS trg_activity_publish ON activity;
CREATE CONSTRAINT TRIGGER trg_activity_publish AFTER INSERT ON activity
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION publish_activity();
