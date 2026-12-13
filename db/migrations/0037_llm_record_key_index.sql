-- Which keyring key served a recorded LLM call: the zero-based index into
-- the profile's effective keyring (agent.Config.APIKeys order) at call
-- time, or NULL when the call had no ring (single key, env fallback, or
-- the transport never reported one). Never key material — rotation
-- decisions stay auditable after the fact without storing secrets here.
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS key_index INT;
