package agent

import (
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// TestConfigFromOpenAICompatibleBaseURL locks the base-URL handling the
// "Custom OpenAI-compatible" profile preset relies on: a self-hosted or relayed
// endpoint is configured through the plain openai format, so ConfigFrom must
// keep a custom host untouched while tolerating the two shapes users paste from
// a provider's docs — a trailing slash and a full /chat/completions endpoint.
// The preset only pre-fills the form, so if this normalization regressed the
// preset would start producing dead profiles.
func TestConfigFromOpenAICompatibleBaseURL(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{"bare /v1 base", "https://gw.example/v1", "https://gw.example/v1"},
		{"trailing slash", "https://gw.example/v1/", "https://gw.example/v1"},
		{"full endpoint pasted", "https://gw.example/v1/chat/completions", "https://gw.example/v1"},
		{"full endpoint with trailing slash", "https://gw.example/v1/chat/completions/", "https://gw.example/v1"},
		{"surrounding whitespace", "  https://gw.example/v1  ", "https://gw.example/v1"},
		{"path-prefixed gateway", "https://gw.example/llm/openai/v1", "https://gw.example/llm/openai/v1"},
		{"host and port", "http://127.0.0.1:4000/v1", "http://127.0.0.1:4000/v1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := ConfigFrom("openai", "custom-model-name", tc.in, "sk-x", "")
			if c.Format != llm.FormatOpenAI {
				t.Fatalf("format=%v, want FormatOpenAI", c.Format)
			}
			if c.BaseURL != tc.want {
				t.Fatalf("base_url=%q, want %q", c.BaseURL, tc.want)
			}
			if c.Model != "custom-model-name" {
				t.Fatalf("model=%q, want the custom model preserved", c.Model)
			}
			if c.Provider() != "openai" {
				t.Fatalf("Provider()=%q, want openai", c.Provider())
			}
			if _, err := c.NewProvider(); err != nil {
				t.Fatalf("NewProvider: %v", err)
			}
		})
	}
}

// TestConfigFromOpenAIEmptyBaseURLKeepsPublicDefault pins the documented
// fallback the preset must not change: an openai profile saved without a base
// URL keeps today's behaviour and resolves against the SDK's public endpoint.
// Existing profiles depend on it, so the preset pre-fills a placeholder only
// and never writes a value.
//
// Note that this is also why the preset cannot by itself prevent a misconfigured
// self-hosted profile from reaching the public endpoint; see the follow-up filed
// against this behaviour.
func TestConfigFromOpenAIEmptyBaseURLKeepsPublicDefault(t *testing.T) {
	c := ConfigFrom("openai", "custom-model-name", "", "sk-x", "")
	if c.Format != llm.FormatOpenAI {
		t.Fatalf("format=%v, want FormatOpenAI", c.Format)
	}
	if c.BaseURL != "" {
		t.Fatalf("base_url=%q, want it left empty so the SDK default applies", c.BaseURL)
	}
	if c.Model != "custom-model-name" {
		t.Fatalf("model=%q, want the custom model preserved", c.Model)
	}
}

// TestOpenAIDefaultModel: with no model set, the openai (Chat Completions)
// format defaults to a model OpenAI still serves. OpenAI's /v1/models dates
// gpt-4o for shutdown on 2027-01-14; its listed replacement is gpt-6-luna.
// Because gpt-6-luna defaults to reasoning_effort=medium (rejected by
// /v1/chat/completions with function tools), the default aligns
// ReasoningEffort to "none". An explicitly chosen model is kept as is.
func TestOpenAIDefaultModel(t *testing.T) {
	const want = "gpt-6-luna"
	const wantEffort = "none"
	if c := ConfigFrom("openai", "", "", "sk-x", ""); c.Model != want || c.ReasoningEffort != wantEffort {
		t.Fatalf("ConfigFrom default model=%q effort=%q, want %q / %q", c.Model, c.ReasoningEffort, want, wantEffort)
	}
	if c := ConfigFrom("openai", " gpt-4o ", "", "sk-x", ""); c.Model != "gpt-4o" || c.ReasoningEffort != "" {
		t.Fatalf("ConfigFrom explicit model=%q effort=%q, want gpt-4o / empty", c.Model, c.ReasoningEffort)
	}

	t.Setenv("ARTEX_LLM_PROVIDER", "openai")
	t.Setenv("OPENAI_API_KEY", "sk-oai")
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("ARTEX_LLM_MODEL", "")
	if c, ok := FromEnv(); !ok || c.Model != want || c.ReasoningEffort != wantEffort {
		t.Fatalf("FromEnv default model=%q effort=%q ok=%v, want %q / %q", c.Model, c.ReasoningEffort, ok, want, wantEffort)
	}

	t.Setenv("ARTEX_LLM_PROVIDER", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	if c, ok := FromEnv(); !ok || c.Format != llm.FormatOpenAI || c.Model != want || c.ReasoningEffort != wantEffort {
		t.Fatalf("FromEnv inferred provider=%v model=%q effort=%q ok=%v, want FormatOpenAI / %q / %q", c.Format, c.Model, c.ReasoningEffort, ok, want, wantEffort)
	}

	t.Setenv("ARTEX_LLM_MODEL", "gpt-4o")
	if c, ok := FromEnv(); !ok || c.Model != "gpt-4o" || c.ReasoningEffort != "" {
		t.Fatalf("FromEnv explicit model=%q effort=%q ok=%v, want gpt-4o / empty", c.Model, c.ReasoningEffort, ok)
	}
}
