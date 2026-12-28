-- Subscription profiles use a separate protected OAuth session, not an API key.
-- Keep the format available after earlier migrations rebuild this constraint.
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_format_check;
ALTER TABLE llm_profiles ADD CONSTRAINT llm_profiles_format_check
    CHECK (format IN ('openai','anthropic','openai-responses','ollama','bedrock-gateway','chatgpt-subscription'));
