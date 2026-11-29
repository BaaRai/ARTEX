-- Independent ChatGPT sign-in registrations. Token values are sealed by the
-- application; this table never uses a shared API-key field for OAuth state.
CREATE TABLE IF NOT EXISTS chatgpt_accounts (
    id BIGSERIAL PRIMARY KEY,
    client_id TEXT NOT NULL UNIQUE CHECK (client_id <> ''),
    subject TEXT NOT NULL CHECK (subject <> ''),
    label TEXT NOT NULL CHECK (label <> ''),
    email TEXT NOT NULL DEFAULT '',
    access_token TEXT NOT NULL DEFAULT '',
    refresh_token TEXT NOT NULL DEFAULT '',
    id_token TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ,
    scope TEXT NOT NULL DEFAULT '',
    token_type TEXT NOT NULL DEFAULT '',
    version BIGINT NOT NULL DEFAULT 0,
    UNIQUE (client_id, subject)
);
ALTER TABLE chatgpt_accounts ADD COLUMN IF NOT EXISTS scope TEXT NOT NULL DEFAULT '';
ALTER TABLE chatgpt_accounts ADD COLUMN IF NOT EXISTS token_type TEXT NOT NULL DEFAULT '';
