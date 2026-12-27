-- depends-on: task_credential_secret_source_compat
-- Migration: keep target-recovered secrets out of the legacy password
-- column. Older readers only know that column, so they must see an empty value
-- for target-supplied rows. New readers use target_secret.
ALTER TABLE task_credentials
    ADD COLUMN IF NOT EXISTS target_secret TEXT NOT NULL DEFAULT '';
ALTER TABLE task_credentials
    ADD COLUMN IF NOT EXISTS secret_write_token TEXT NOT NULL DEFAULT '';

UPDATE task_credentials
SET target_secret = password,
    password = ''
WHERE source = 'target'
  AND target_secret = ''
  AND password <> '';

CREATE OR REPLACE FUNCTION task_credentials_sync_secret_source() RETURNS trigger AS $$
DECLARE
    legacy_write BOOLEAN;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.source = 'target' AND NEW.target_secret = '' AND NEW.password <> '' THEN
            NEW.target_secret := NEW.password;
            NEW.password := '';
        END IF;
        IF NEW.source IN ('agent', 'target') THEN
            NEW.secret_source := NEW.source;
        END IF;
        RETURN NEW;
    END IF;

    legacy_write := NEW.secret_write_token IS NOT DISTINCT FROM OLD.secret_write_token;

    IF NEW.source = 'target'
        AND NEW.target_secret IS NOT DISTINCT FROM OLD.target_secret
        AND NEW.password IS DISTINCT FROM OLD.password THEN
        NEW.target_secret := NEW.password;
        NEW.password := '';
    ELSIF NEW.source <> 'target'
        AND NEW.source IS DISTINCT FROM OLD.source
        AND NEW.target_secret IS NOT DISTINCT FROM OLD.target_secret THEN
        NEW.target_secret := '';
    END IF;

    IF NEW.source IS DISTINCT FROM OLD.source THEN
        NEW.secret_source := NEW.source;
    END IF;

    IF legacy_write
        AND NEW.source = 'user'
        AND NEW.secret_source = 'agent'
        AND NEW.password IS DISTINCT FROM OLD.password THEN
        NEW.secret_source := 'user';
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_task_credentials_secret_source_compat ON task_credentials;
CREATE TRIGGER trg_task_credentials_secret_source_compat
BEFORE INSERT OR UPDATE ON task_credentials
FOR EACH ROW EXECUTE FUNCTION task_credentials_sync_secret_source();
