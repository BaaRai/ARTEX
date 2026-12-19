-- Allow the claude-code LLM profile format (Claude Code subscription OAuth login).
-- schema.sql recreates this constraint on every startup; this migration records
-- the change for existing databases.
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_format_check;
ALTER TABLE llm_profiles ADD CONSTRAINT llm_profiles_format_check
    CHECK (format IN ('openai','anthropic','openai-responses','ollama','bedrock-gateway','claude-code'));
