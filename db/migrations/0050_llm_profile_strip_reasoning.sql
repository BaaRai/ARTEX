-- Strip reasoning_content from assistant messages in outgoing Chat Completions bodies (openai format).
-- Default '' (or 'off') = keep the field (historical behavior; DeepSeek-style endpoints require it echoed back verbatim);
-- 'on' = always strip — required by gateways that reject the field on input with 422 extra_forbidden (Mistral,
-- including behind a proxy under a different host).
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS strip_reasoning_content TEXT NOT NULL DEFAULT '';
