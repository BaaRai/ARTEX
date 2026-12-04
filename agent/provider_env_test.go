package agent

import (
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// ARTEX_LLM_PROVIDER is matched regardless of case and surrounding spaces. A
// miss used to fall through to anthropic: "Ollama" then sent ANTHROPIC_API_KEY
// to the Ollama base URL.
func TestFromEnvProviderIsCaseInsensitive(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
	t.Setenv("OPENAI_API_KEY", "sk-oai")
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("ARTEX_LLM_MODEL", "")
	for _, tc := range []struct {
		env  string
		want llm.Format
		key  string
	}{
		{"Ollama", FormatOllama, ""},
		{" OLLAMA ", FormatOllama, ""},
		{"OpenAI", llm.FormatOpenAI, "sk-oai"},
		{"OpenAI-Responses", llm.FormatOpenAIResponses, "sk-oai"},
		{"Anthropic", llm.FormatAnthropic, "sk-ant-secret"},
	} {
		t.Setenv("ARTEX_LLM_PROVIDER", tc.env)
		c, ok := FromEnv()
		if !ok {
			t.Fatalf("%q: FromEnv returned ok=false", tc.env)
		}
		if c.Format != tc.want || c.APIKey != tc.key {
			t.Fatalf("%q: format=%v key=%q, want format=%v key=%q", tc.env, c.Format, c.APIKey, tc.want, tc.key)
		}
	}
}

func TestBedrockGatewayEnvDoesNotInheritPublicProviderKey(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROVIDER", "bedrock-gateway")
	t.Setenv("ARTEX_LLM_BASE_URL", "https://gateway.example.com/bedrock")
	t.Setenv("ARTEX_LLM_MODEL", "test.model")
	t.Setenv("ANTHROPIC_API_KEY", "unrelated-anthropic-key")
	t.Setenv("ARTEX_LLM_API_KEY", "")
	if _, ok := FromEnv(); ok {
		t.Fatal("gateway inherited an unrelated key")
	}
	t.Setenv("ARTEX_LLM_API_KEY", "synthetic-gateway-token")
	t.Setenv("ARTEX_LLM_CUSTOM_HEADERS", "X-Example-Route: demo")
	c, ok := FromEnv()
	if !ok || c.Format != FormatBedrockGateway || c.APIKey != "synthetic-gateway-token" || c.CustomHeaders != "X-Example-Route: demo" {
		t.Fatal("gateway environment was not resolved")
	}
}

// An Anthropic profile with no model used to default to Opus, the slowest and most
// expensive model, for every role. The default is now Sonnet; an explicit model wins.
func TestFromEnvDefaultAnthropicModelIsSonnet(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROVIDER", "anthropic")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant")
	t.Setenv("ARTEX_LLM_MODEL", "")
	c, ok := FromEnv()
	if !ok || c.Model != "claude-sonnet-5-5" {
		t.Fatalf("model=%q ok=%v, want claude-sonnet-5-5", c.Model, ok)
	}
	if got := ConfigFrom("anthropic", "", "", "k", "").Model; got != "claude-sonnet-5-5" {
		t.Fatalf("ConfigFrom default model=%q, want claude-sonnet-5-5", got)
	}
}

func TestFromEnvExplicitAnthropicModelWins(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROVIDER", "anthropic")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant")
	t.Setenv("ARTEX_LLM_MODEL", "claude-opus-4-8")
	if c, _ := FromEnv(); c.Model != "claude-opus-4-8" {
		t.Fatalf("model=%q, want the explicit claude-opus-4-8", c.Model)
	}
	if got := ConfigFrom("anthropic", "claude-opus-4-8", "", "k", "").Model; got != "claude-opus-4-8" {
		t.Fatalf("ConfigFrom model=%q, want claude-opus-4-8", got)
	}
}
