-- Which keyring key a recorded LLM call last attempted: the zero-based
-- index into the transport's cleaned/deduped ring (agent effectiveAPIKeys
-- order — duplicate secret values collapse to their first row), or NULL
-- when the call had no ring (single key, env fallback, or the transport
-- never reported one). Never key material — rotation decisions stay
-- auditable after the fact without storing secrets here.
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS key_index INT;
