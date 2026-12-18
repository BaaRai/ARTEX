-- Rename the seeded legacy ARTEX account to the neutral admin username.
-- Existing installs keep their password hash, sessions and audit references.
UPDATE users
SET username = 'admin',
    display_name = CASE WHEN display_name = 'ARTEX' THEN 'admin' ELSE display_name END,
    updated_at = now()
WHERE lower(username) = 'artex'
  AND NOT EXISTS (SELECT 1 FROM users WHERE lower(username) = 'admin');
