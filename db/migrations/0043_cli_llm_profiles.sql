-- Subscription-CLI profiles: Claude Code ('claude-cli') and the Antigravity CLI
-- ('antigravity-cli'). Keyless; the signed-in CLI on the server host is the credential.
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_format_check;
ALTER TABLE llm_profiles ADD CONSTRAINT llm_profiles_format_check
    CHECK (format IN ('openai','anthropic','openai-responses','ollama','bedrock-gateway','claude-cli','antigravity-cli'));
