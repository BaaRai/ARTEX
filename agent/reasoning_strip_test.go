package agent

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReasoningStripTransportDropsFieldKeepsRest(t *testing.T) {
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id":"x","choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer srv.Close()

	in := `{"model":"mistral-small","reasoning_effort":"high","messages":[` +
		`{"role":"assistant","content":"hi","reasoning_content":"(reasoning elided by context compaction)","tool_calls":[{"id":"x","type":"function","function":{"name":"Read","arguments":"{}"}}]},` +
		`{"role":"tool","tool_call_id":"x","content":"ok"}]}`
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := reasoningStripTransport{base: http.DefaultTransport}.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	resp.Body.Close()

	if strings.Contains(gotBody, "reasoning_content") {
		t.Fatalf("reasoning_content still on the wire: %s", gotBody)
	}
	if !strings.Contains(gotBody, `"tool_calls"`) || !strings.Contains(gotBody, `"reasoning_effort":"high"`) {
		t.Fatalf("other fields were damaged: %s", gotBody)
	}

	expected := `{"messages":[{"content":"hi","role":"assistant","tool_calls":[{"function":{"arguments":"{}","name":"Read"},"id":"x","type":"function"}]},{"content":"ok","role":"tool","tool_call_id":"x"}],"model":"mistral-small","reasoning_effort":"high"}`

	if gotBody != expected {
		t.Fatalf("expected %q, got %q", expected, gotBody)
	}

}

// roundTripStrip sends body through reasoningStripTransport to a capturing
// server at path and returns what the server actually received.
func roundTripStrip(t *testing.T, path, body string) string {
	t.Helper()
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id":"x","choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer srv.Close()

	req, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := reasoningStripTransport{base: http.DefaultTransport}.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	resp.Body.Close()
	return got
}

func TestReasoningStripTransportEdgeCases(t *testing.T) {
	withField := `{"messages":[{"role":"assistant","content":"hi","reasoning_content":"secret"}]}`

	// A non-chat-completions path (Responses API) must pass the body through untouched.
	if got := roundTripStrip(t, "/v1/responses", withField); got != withField {
		t.Errorf("responses path rewritten: %s", got)
	}
	// A non-JSON body must pass through untouched.
	if got := roundTripStrip(t, "/v1/chat/completions", "not json"); got != "not json" {
		t.Errorf("non-JSON body rewritten: %q", got)
	}
	// Messages without reasoning_content must stay byte-identical (no needless re-marshal).
	clean := `{"messages":[{"role":"assistant","content":"hi","tool_calls":[]}]}`
	if got := roundTripStrip(t, "/v1/chat/completions", clean); got != clean {
		t.Errorf("clean body rewritten: %s", got)
	}
	// Every assistant message carrying the field is stripped; the rest survives.
	multi := `{"messages":[` +
		`{"role":"user","content":"a"},` +
		`{"role":"assistant","content":"1","reasoning_content":"r1"},` +
		`{"role":"assistant","content":"2"},` +
		`{"role":"assistant","content":"3","reasoning_content":"r3"}]}`
	got := roundTripStrip(t, "/v1/chat/completions", multi)
	if strings.Contains(got, "reasoning_content") || strings.Contains(got, "secret") {
		t.Errorf("reasoning_content survived: %s", got)
	}
	for _, want := range []string{`"content":"a"`, `"content":"1"`, `"content":"2"`, `"content":"3"`} {
		if !strings.Contains(got, want) {
			t.Errorf("lost %s in %s", want, got)
		}
	}
}

func TestShouldStripReasoningContent(t *testing.T) {
	cases := map[string]bool{
		"on":    true,
		"ON":    true,
		"true":  true,
		"1":     true,
		"yes":   true,
		" off ": false,
		"":      false,
		"auto":  false,
	}
	for in, want := range cases {
		if got := (Config{StripReasoningContent: in}).shouldStripReasoningContent(); got != want {
			t.Errorf("shouldStripReasoningContent(%q) = %v, want %v", in, got, want)
		}
	}
}
