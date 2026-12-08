package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestCyberAccessTransportAddsProgram(t *testing.T) {
	var got map[string]any
	base := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(nil)), Header: make(http.Header)}, nil
	})
	req, _ := http.NewRequest(http.MethodPost, "https://api.openai.com/v1/responses", bytes.NewBufferString(`{"model":"gpt-6-sol"}`))
	if _, err := (cyberAccessTransport{base: base, program: "daybreak_blue"}).RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	programs, ok := got["access_programs"].(map[string]any)
	if !ok || programs["cyber"] != "daybreak_blue" {
		t.Fatalf("access_programs=%#v", got["access_programs"])
	}
}

func TestNormalizeCyberAccessProgram(t *testing.T) {
	for _, value := range []string{"", "standard", "daybreak_blue", "daybreak_red"} {
		if got, err := normalizeCyberAccessProgram(value); err != nil || got != value {
			t.Fatalf("normalize(%q)=(%q,%v)", value, got, err)
		}
	}
	if _, err := normalizeCyberAccessProgram("blue"); err == nil {
		t.Fatal("invalid program accepted")
	}
}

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
