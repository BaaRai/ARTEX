package agent

import (
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// TestConfigFromOpenAIResponses locks the openai-responses format wiring:
// ConfigFrom resolves the Responses format, strips a full /responses endpoint
// back to the API base, and Provider() round-trips the short name. NewProvider
// must build a working provider for it.
func TestConfigFromOpenAIResponses(t *testing.T) {
	c := ConfigFrom("openai-responses", "gpt-5", "https://gw.example/v1/responses", "sk-x", "")
	if c.Format != llm.FormatOpenAIResponses {
		t.Fatalf("format=%v, want FormatOpenAIResponses", c.Format)
	}
	if c.BaseURL != "https://gw.example/v1" {
		t.Fatalf("base_url=%q, want the /responses suffix stripped", c.BaseURL)
	}
	if c.Provider() != "openai-responses" {
		t.Fatalf("Provider()=%q", c.Provider())
	}
	if !c.Stream { // default streaming preserved
		t.Fatal("Stream should default true")
	}
	if _, err := c.NewProvider(); err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
}

// TestOpenAIResponsesDefaultModel: with no model set, the openai-responses
// format defaults to a model OpenAI still serves. gpt-5 shuts down on
// 2026-12-11 (OpenAI deprecations page); its listed replacement is gpt-6.2-sol.
// An explicitly chosen model is kept as is.
func TestOpenAIResponsesDefaultModel(t *testing.T) {
	const want = "gpt-6.2-sol"
	if c := ConfigFrom("openai-responses", "", "", "sk-x", ""); c.Model != want {
		t.Fatalf("ConfigFrom default model=%q, want %q", c.Model, want)
	}
	if c := ConfigFrom("openai-responses", " gpt-5 ", "", "sk-x", ""); c.Model != "gpt-5" {
		t.Fatalf("ConfigFrom explicit model=%q, want gpt-5 kept", c.Model)
	}

	t.Setenv("ARTEX_LLM_PROVIDER", "openai-responses")
	t.Setenv("OPENAI_API_KEY", "sk-oai")
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("ARTEX_LLM_MODEL", "")
	c, ok := FromEnv()
	if !ok || c.Model != want {
		t.Fatalf("FromEnv default model=%q ok=%v, want %q", c.Model, ok, want)
	}
	t.Setenv("ARTEX_LLM_MODEL", "gpt-5")
	if c, ok := FromEnv(); !ok || c.Model != "gpt-5" {
		t.Fatalf("FromEnv explicit model=%q ok=%v, want gpt-5 kept", c.Model, ok)
	}
}
