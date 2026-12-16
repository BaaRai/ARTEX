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
}

func TestBaseURLRejectsReasoningContent(t *testing.T) {
	cases := map[string]bool{
		"https://api.mistral.ai/v1":      true,
		"https://foo.mistral.ai/v1":      true,
		"https://api.deepseek.com/v1":    false,
		"https://api.openai.com/v1":      false,
		"https://my-gateway.example.com": false,
		"":                               false,
		"://bad-url":                     false,
	}
	for in, want := range cases {
		if got := baseURLRejectsReasoningContent(in); got != want {
			t.Errorf("baseURLRejectsReasoningContent(%q) = %v, want %v", in, got, want)
		}
	}
}
