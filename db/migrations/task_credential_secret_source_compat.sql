-- depends-on: task_credential_target_source
-- Migration: binaries that predate secret_source still write task
-- credentials after this schema is installed. Their INSERT/UPDATE omits the
-- column, so derive it from the writer they do send. This also repairs a
-- source transition made by such a writer during the upgrade overlap.
CREATE OR REPLACE FUNCTION task_credentials_sync_secret_source() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.secret_source := NEW.source;
    ELSIF NEW.source IS DISTINCT FROM OLD.source THEN
        NEW.secret_source := NEW.source;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_task_credentials_secret_source_compat ON task_credentials;
CREATE TRIGGER trg_task_credentials_secret_source_compat
BEFORE INSERT OR UPDATE ON task_credentials
FOR EACH ROW EXECUTE FUNCTION task_credentials_sync_secret_source();
