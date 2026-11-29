-- Associate a plan profile with its own ChatGPT registration.
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS chatgpt_account_id BIGINT REFERENCES chatgpt_accounts(id) ON DELETE SET NULL;
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_format_check;
ALTER TABLE llm_profiles ADD CONSTRAINT llm_profiles_format_check
    CHECK (format IN ('openai','anthropic','openai-responses','ollama','bedrock-gateway','chatgpt-plan'));
