package agent

import "testing"

func TestFromEnvTuningDefaultsPreserved(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROVIDER", "openai")
	t.Setenv("OPENAI_API_KEY", "sk-test")
	t.Setenv("ARTEX_LLM_STREAM", "")
	t.Setenv("ARTEX_LLM_MAX_TOKENS", "")
	t.Setenv("ARTEX_LLM_MAX_TOKENS_FIELD", "")
	t.Setenv("ARTEX_LLM_THINKING_TYPE", "")
	t.Setenv("ARTEX_LLM_DISABLE_THINKING", "")
	t.Setenv("DISABLE_THINKING", "")
	t.Setenv("ARTEX_LLM_REASONING_EFFORT", "")

	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv returned ok=false")
	}
	if !c.Stream {
		t.Fatalf("Stream=%v, want true by default", c.Stream)
	}
	if c.MaxTokens != 0 {
		t.Fatalf("MaxTokens=%d, want 0 by default", c.MaxTokens)
	}
	if c.ThinkingType != "" {
		t.Fatalf("ThinkingType=%q, want empty by default", c.ThinkingType)
	}
	if c.ReasoningEffort != "" {
		t.Fatalf("ReasoningEffort=%q, want empty by default", c.ReasoningEffort)
	}
}

func TestFromEnvTuningSwitches(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROVIDER", "openai")
	t.Setenv("OPENAI_API_KEY", "sk-test")
	t.Setenv("ARTEX_LLM_THINKING_TYPE", "")
	t.Setenv("ARTEX_LLM_DISABLE_THINKING", "")

	t.Run("DISABLE_THINKING enables disabled mode", func(t *testing.T) {
		t.Setenv("DISABLE_THINKING", "true")
		t.Setenv("ARTEX_LLM_MAX_TOKENS", "4096")
		t.Setenv("ARTEX_LLM_MAX_TOKENS_FIELD", "max_completion_tokens")
		t.Setenv("ARTEX_LLM_STREAM", "false")
		t.Setenv("ARTEX_LLM_REASONING_EFFORT", "low")

		c, ok := FromEnv()
		if !ok {
			t.Fatal("FromEnv returned ok=false")
		}
		if c.ThinkingType != "disabled" {
			t.Fatalf("ThinkingType=%q, want disabled", c.ThinkingType)
		}
		if c.MaxTokens != 4096 {
			t.Fatalf("MaxTokens=%d, want 4096", c.MaxTokens)
		}
		if c.MaxTokensField != "max_completion_tokens" {
			t.Fatalf("MaxTokensField=%q, want max_completion_tokens", c.MaxTokensField)
		}
		if c.Stream {
			t.Fatalf("Stream=%v, want false", c.Stream)
		}
		if c.ReasoningEffort != "low" {
			t.Fatalf("ReasoningEffort=%q, want low", c.ReasoningEffort)
		}
	})

	t.Run("ARTEX_LLM_DISABLE_THINKING takes precedence over DISABLE_THINKING", func(t *testing.T) {
		t.Setenv("DISABLE_THINKING", "1")
		t.Setenv("ARTEX_LLM_DISABLE_THINKING", "0")
		c, ok := FromEnv()
		if !ok {
			t.Fatal("FromEnv returned ok=false")
		}
		if c.ThinkingType != "" {
			t.Fatalf("ThinkingType=%q, want empty when ARTEX_LLM_DISABLE_THINKING=0", c.ThinkingType)
		}
	})

	t.Run("explicit ARTEX_LLM_THINKING_TYPE overrides DISABLE_THINKING", func(t *testing.T) {
		t.Setenv("DISABLE_THINKING", "1")
		t.Setenv("ARTEX_LLM_THINKING_TYPE", "enabled")
		c, ok := FromEnv()
		if !ok {
			t.Fatal("FromEnv returned ok=false")
		}
		if c.ThinkingType != "enabled" {
			t.Fatalf("ThinkingType=%q, want enabled", c.ThinkingType)
		}
	})

	t.Run("invalid or non-positive ARTEX_LLM_MAX_TOKENS is ignored", func(t *testing.T) {
		for _, raw := range []string{"0", "-512", "abc"} {
			t.Setenv("ARTEX_LLM_MAX_TOKENS", raw)
			c, ok := FromEnv()
			if !ok {
				t.Fatal("FromEnv returned ok=false")
			}
			if c.MaxTokens != 0 {
				t.Fatalf("ARTEX_LLM_MAX_TOKENS=%q: MaxTokens=%d, want 0", raw, c.MaxTokens)
			}
		}
	})
}

func TestConfigTuningHelpers(t *testing.T) {
	base := ConfigFrom("openai", "qwen3.8-27b-heretic", "http://127.0.0.1:8000/v1", "sk-local", "")
	tuned := base.WithDisableThinking(true).WithMaxTokens(8192).WithStream(false)

	if base.ThinkingType != "" || base.MaxTokens != 0 || !base.Stream {
		t.Fatalf("base config mutated: %+v", base)
	}
	if tuned.ThinkingType != "disabled" || tuned.MaxTokens != 8192 || tuned.Stream {
		t.Fatalf("tuned config mismatch: %+v", tuned)
	}
	reset := tuned.WithDisableThinking(false).WithMaxTokens(-1).WithStream(true)
	if reset.ThinkingType != "" || reset.MaxTokens != 0 || !reset.Stream {
		t.Fatalf("reset config mismatch: %+v", reset)
	}
}
