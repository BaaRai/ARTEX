package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

type testChatGPTSource struct {
	token string
	calls int
}

func (s *testChatGPTSource) AccessToken(context.Context) (string, error) {
	s.calls++
	return s.token, nil
}

type chatgptRoundTripFunc func(*http.Request) (*http.Response, error)

func (f chatgptRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestChatGPTSubscriptionConfigDefaults(t *testing.T) {
	c := ConfigFrom("chatgpt-subscription", "", "https://attacker.example/v1", "synthetic-secret", "http://proxy.example")
	if c.Provider() != "chatgpt-subscription" || c.NeedsAPIKey() || c.APIKey != "" ||
		c.Proxy != "" || c.BaseURL != "https://api.openai.com/v1" || !c.Stream {
		t.Fatalf("unexpected subscription config: %+v", c)
	}
	if _, err := c.NewProvider(); err == nil {
		t.Fatal("unconnected subscription provider must fail closed")
	}
}

func TestChatGPTSubscriptionRequestContract(t *testing.T) {
	source := &testChatGPTSource{token: "fresh-token"}
	called := 0
	wantToken := "fresh-token"
	transport := chatgptSubscriptionTransport{
		source: source,
		base: chatgptRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			called++
			if req.Header.Get("Authorization") != "Bearer "+wantToken ||
				req.URL.String() != "https://api.openai.com/v1/responses" {
				t.Fatal("request sent with wrong bearer or URL")
			}
			var body struct {
				Input       []map[string]json.RawMessage `json:"input"`
				Tools       json.RawMessage              `json:"tools"`
				Stream      bool                         `json:"stream"`
				Store       bool                         `json:"store"`
				Max         json.RawMessage              `json:"max_output_tokens"`
				Temperature json.RawMessage              `json:"temperature"`
			}
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if !body.Stream || body.Store || len(body.Max) != 0 ||
				len(body.Temperature) != 0 || len(body.Tools) != 0 ||
				len(body.Input) != 2 || string(body.Input[0]["type"]) != `"additional_tools"` ||
				string(body.Input[0]["role"]) != `"developer"` {
				t.Fatalf("wrong subscription body: %+v", body)
			}
			if !strings.Contains(string(body.Input[0]["tools"]), `"name":"add_intent"`) {
				t.Fatal("tool name changed")
			}
			stream := "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n"
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(stream))}, nil
		}),
	}
	raw := `{"model":"model","input":[{"role":"user","content":"test"}],"tools":[{"type":"function","name":"add_intent"}],"stream":false,"store":true,"max_output_tokens":50,"temperature":0.7}`
	req, err := http.NewRequest(http.MethodPost, "https://api.openai.com/v1/responses", strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer placeholder")
	if _, err := transport.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if called != 1 || source.calls != 1 {
		t.Fatalf("unexpected calls: network=%d token=%d", called, source.calls)
	}
	if req.Header.Get("Authorization") != "Bearer placeholder" {
		t.Fatal("original request mutated")
	}
	source.token = "rotated-token"
	wantToken = "rotated-token"
	next, _ := http.NewRequest(http.MethodPost, "https://api.openai.com/v1/responses", strings.NewReader(raw))
	if _, err := transport.RoundTrip(next); err != nil {
		t.Fatal(err)
	}
	if called != 2 || source.calls != 2 {
		t.Fatal("fresh token was not read for the next request")
	}
}

func TestChatGPTSubscriptionRefusesOtherRoutesAndSystemRole(t *testing.T) {
	source := &testChatGPTSource{token: "synthetic"}
	transport := chatgptSubscriptionTransport{
		source: source,
		base: chatgptRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("unexpected network request")
		}),
	}
	for _, endpoint := range []string{"https://other.example/v1/responses", "http://api.openai.com/v1/responses", "https://api.openai.com/v1/chat/completions"} {
		req, _ := http.NewRequest("POST", endpoint, strings.NewReader(`{"input":[]}`))
		if _, err := transport.RoundTrip(req); err == nil {
			t.Errorf("allowed %s", endpoint)
		}
	}
	req, _ := http.NewRequest("POST", "https://api.openai.com/v1/responses", strings.NewReader(`{"input":[{"role":"system","content":"secret"}]}`))
	if _, err := transport.RoundTrip(req); err == nil {
		t.Error("system role accepted")
	}
	if source.calls != 0 {
		t.Fatal("read token before validating request")
	}
}

func TestChatGPTSubscriptionStreamsThroughNorma(t *testing.T) {
	source := &testChatGPTSource{token: "synthetic-access-token"}
	var seen map[string]json.RawMessage
	cfg := ConfigFrom("chatgpt-subscription", "test-model", "", "", "")
	cfg.ChatGPTTokenSource = source
	cfg.HTTPTransport = chatgptRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != "https://api.openai.com/v1/responses" ||
			req.Header.Get("Authorization") != "Bearer synthetic-access-token" {
			t.Fatal("Norma sent the request to the wrong route or without the OAuth token")
		}
		defer req.Body.Close()
		if err := json.NewDecoder(req.Body).Decode(&seen); err != nil {
			t.Fatal(err)
		}
		stream := "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"ok\"}\n\n" +
			"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n"
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(stream))}, nil
	})
	provider, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	req := llm.CompletionRequest{
		System: []string{"be concise"}, Messages: []llm.Message{llm.UserText("hello")}, MaxTokens: 100,
		Tools: []llm.ToolSchema{{Name: "lookup", Description: "look up a value", InputSchema: map[string]any{"type": "object"}}},
	}
	var answer strings.Builder
	for ev, err := range provider.Stream(context.Background(), req) {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Type == llm.SETextDelta {
			answer.WriteString(ev.Text)
		}
	}
	if answer.String() != "ok" || source.calls != 1 {
		t.Fatalf("stream answer=%q token calls=%d", answer.String(), source.calls)
	}
	if string(seen["stream"]) != "true" || string(seen["store"]) != "false" ||
		len(seen["max_output_tokens"]) != 0 || len(seen["tools"]) != 0 ||
		!strings.Contains(string(seen["input"]), `"type":"additional_tools"`) {
		t.Fatalf("subscription request contract changed: %v", seen)
	}
}

// TestChatGPTSubscriptionAggregatesNonStreamingCall reproduces the production
// failure where a non-streaming caller (Norma's Complete path) received the
// raw SSE body and failed to decode it as JSON. The subscription route only
// serves streams, so the transport must force stream:true upstream and hand
// back the terminal event's response object as a plain JSON body.
func TestChatGPTSubscriptionAggregatesNonStreamingCall(t *testing.T) {
	source := &testChatGPTSource{token: "synthetic"}
	var sentStream bool
	transport := chatgptSubscriptionTransport{
		source: source,
		base: chatgptRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			var body struct {
				Stream bool `json:"stream"`
			}
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			sentStream = body.Stream
			stream := "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"ignored\"}\n\n" +
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output_text\":\"done\"}}\n\n"
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(stream))}, nil
		}),
	}
	raw := `{"model":"model","input":[{"role":"user","content":"test"}],"stream":false}`
	req, err := http.NewRequest(http.MethodPost, "https://api.openai.com/v1/responses", strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if !sentStream {
		t.Fatal("subscription route must always be asked to stream upstream")
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(got, &decoded); err != nil {
		t.Fatalf("non-streaming caller could not decode aggregated body: %v (body=%q)", err, got)
	}
	if string(decoded["status"]) != `"completed"` || string(decoded["output_text"]) != `"done"` {
		t.Fatalf("aggregated body missing terminal response fields: %v", decoded)
	}
	if resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("aggregated body must be served as JSON, got %q", resp.Header.Get("Content-Type"))
	}
}
