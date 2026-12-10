-- Multi-user roles (admin, readonly) on the users table and password hash backfill
-- from settings['auth.password_hash'].
--
-- Every CHECK constraint is named (users_role_valid), matching 0029_users.sql.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'admin';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'users'::regclass AND conname = 'users_role_valid'
    ) THEN
        ALTER TABLE users
            ADD CONSTRAINT users_role_valid CHECK (role IN ('admin', 'readonly'));
    END IF;
END
$$;

-- Backfill the existing operator's password hash from settings['auth.password_hash'].
-- Migration 0029 already seeded the break-glass 'ARTEX' row with password_hash = NULL;
-- copy the hash onto it when no local user has a password yet, or insert 'ARTEX' if
-- no local user row exists at all. Idempotent and a no-op on a fresh install.
UPDATE users u
SET password_hash  = h.value,
    role           = 'admin',
    is_break_glass = TRUE,
    updated_at     = now()
FROM settings h
WHERE h.key = 'auth.password_hash'
  AND btrim(h.value) <> ''
  AND lower(u.username) = 'artex'
  AND u.source = 'local'
  AND u.password_hash IS NULL
  AND NOT EXISTS (
      SELECT 1 FROM users WHERE source = 'local' AND password_hash IS NOT NULL
  );

INSERT INTO users (username, display_name, password_hash, source, is_break_glass, role)
SELECT 'ARTEX', 'ARTEX', h.value, 'local', TRUE, 'admin'
FROM settings h
WHERE h.key = 'auth.password_hash'
  AND btrim(h.value) <> ''
  AND NOT EXISTS (SELECT 1 FROM users WHERE source = 'local')
ON CONFLICT ((lower(username))) DO NOTHING;
