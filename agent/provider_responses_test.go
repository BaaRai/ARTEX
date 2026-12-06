package agent

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestOpenAIResponsesExtraBodyOnWire(t *testing.T) {
	extra, err := ParseExtraBody(`{"access_programs":{"cyber":"daybreak_blue"}}`)
	if err != nil {
		t.Fatal(err)
	}
	wire := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/responses" {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			wire <- body
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	client, err := quotaAwareHTTPClient("", "", "")
	if err != nil {
		t.Fatal(err)
	}
	transport := client.Transport.(quotaAwareTransport)
	transport.extraBody = extra
	client.Transport = transport
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/responses", strings.NewReader(`{"model":"gpt-5.6-sol","input":"ping"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	var got struct {
		Model          string            `json:"model"`
		Input          string            `json:"input"`
		AccessPrograms map[string]string `json:"access_programs"`
	}
	if err := json.Unmarshal(<-wire, &got); err != nil {
		t.Fatal(err)
	}
	if got.Model != "gpt-5.6-sol" || got.Input != "ping" || got.AccessPrograms["cyber"] != "daybreak_blue" {
		t.Fatalf("Responses request fields changed or extra arguments missing: %+v", got)
	}
	// Other provider calls can share the HTTP client; extras apply only to Responses.
	resp, err = client.Get(srv.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}

func TestOpenAIResponsesExtraBodyRejectsCoreFields(t *testing.T) {
	for _, raw := range []string{`{"model":"other"}`, `{"input":"other"}`, `[]`} {
		if _, err := ParseExtraBody(raw); err == nil {
			t.Errorf("ParseExtraBody(%q) accepted a replacement or non-object", raw)
		}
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
