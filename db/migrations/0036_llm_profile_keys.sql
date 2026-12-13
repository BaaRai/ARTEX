-- Multi-key keyring for LLM profiles: one profile (e.g. several NVIDIA NIM or
-- OpenAI/Anthropic accounts behind the same endpoint) can hold several API
-- keys, and the transport rotates across the enabled rows in created_at order.
-- Global configuration, like llm_profiles itself: not part of a task archive.
--
-- The legacy single llm_profiles.api_key keeps working exactly as before:
-- db.ProfileAPIKeys falls back to it when a profile has no keyring rows at
-- all. A profile whose keyring rows are all disabled has no effective keys
-- (no legacy fallback in that case).
--
-- api_key is sealed at rest by db/secrets.go with a row-bound AAD
-- ("llm_profile_keys.api_key:<profile_id>:<key_id>"), so ciphertext moved
-- between rows fails authentication; api_key_hint carries only the
-- last 4 characters ("…last4") for display. fail_count / cooldown_until /
-- last_used_at are the rotation state persisted by db.TouchLLMKey /
-- db.FailLLMKey / db.ResetLLMKeyFailures; NULL cooldown means "not cooling
-- down", NULL last_used_at means "never used".
CREATE TABLE IF NOT EXISTS llm_profile_keys (
    id             BIGSERIAL PRIMARY KEY,
    profile_id     BIGINT NOT NULL REFERENCES llm_profiles(id) ON DELETE CASCADE,
    label          TEXT NOT NULL CHECK (length(btrim(label)) > 0),
    api_key        TEXT NOT NULL,
    api_key_hint   TEXT NOT NULL DEFAULT '',
    enabled        BOOLEAN NOT NULL DEFAULT true,
    fail_count     INTEGER NOT NULL DEFAULT 0 CHECK (fail_count >= 0),
    cooldown_until TIMESTAMPTZ,
    last_used_at   TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_llm_profile_keys_profile_created
    ON llm_profile_keys(profile_id, created_at, id);
DROP TRIGGER IF EXISTS trg_llm_profile_keys_upd ON llm_profile_keys;
CREATE TRIGGER trg_llm_profile_keys_upd BEFORE UPDATE ON llm_profile_keys
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
