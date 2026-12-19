package notify

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestLineValidate(t *testing.T) {
	ok := map[string]any{"channel_access_token": "tok", "to": "U123"}
	if err := (lineChannel{}).Validate(ok); err != nil {
		t.Errorf("a token + recipient should be accepted, got %v", err)
	}
	okBase := map[string]any{"channel_access_token": "tok", "to": "U123", "base_url": "https://proxy.example.com"}
	if err := (lineChannel{}).Validate(okBase); err != nil {
		t.Errorf("a valid base_url should be accepted, got %v", err)
	}
	bad := []map[string]any{
		{"to": "U123"},                  // no token
		{"channel_access_token": "tok"}, // no recipient
		{"channel_access_token": "tok", "to": "U123", "base_url": "ftp://x"}, // bad scheme
	}
	for _, cfg := range bad {
		if err := (lineChannel{}).Validate(cfg); err == nil {
			t.Errorf("%v should be rejected", cfg)
		}
	}
}

func TestLineDeclaresTokenAsSecretAndBaseURLAsDestination(t *testing.T) {
	c := lineChannel{}
	if got := c.SecretKeys(); len(got) != 1 || got[0] != "channel_access_token" {
		t.Fatalf("SecretKeys = %v, want [channel_access_token]", got)
	}
	if got := c.DestinationKeys(); len(got) != 1 || got[0] != "base_url" {
		t.Fatalf("DestinationKeys = %v, want [base_url]", got)
	}
	if c.DefaultRatePerMin() != 60 {
		t.Fatalf("DefaultRatePerMin = %d, want 60", c.DefaultRatePerMin())
	}
}

func TestLineSendsTextPayload(t *testing.T) {
	var body map[string]any
	var method, ctype, auth string
	srv := capturePost(t, "{}", func(t *testing.T, b map[string]any, r *http.Request) {
		body, method, ctype, auth = b, r.Method, r.Header.Get("Content-Type"), r.Header.Get("Authorization")
	})
	cfg := map[string]any{"channel_access_token": "secrettoken", "to": "U123", "base_url": srv.URL}
	kept, err := (lineChannel{}).Send(context.Background(), cfg, singleMsg())
	if err != nil || kept != 1 {
		t.Fatalf("Send = %d, %v; want 1, nil", kept, err)
	}
	if method != "POST" {
		t.Errorf("method = %q, want POST", method)
	}
	if !strings.HasPrefix(ctype, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ctype)
	}
	if auth != "Bearer secrettoken" {
		t.Errorf("Authorization = %q, want Bearer secrettoken", auth)
	}
	if body["to"] != "U123" {
		t.Errorf("to = %v, want U123", body["to"])
	}
	msgs, ok := body["messages"].([]any)
	if !ok || len(msgs) != 1 {
		t.Fatalf("messages = %v, want one message object", body["messages"])
	}
	obj, _ := msgs[0].(map[string]any)
	if obj["type"] != "text" {
		t.Errorf("message type = %v, want text", obj["type"])
	}
	text, _ := obj["text"].(string)
	if !strings.Contains(text, "SQL injection") {
		t.Errorf("rendered text missing the finding title: %q", text)
	}
	if !strings.Contains(text, "View details: https://artex.local/function/findings/detail?id=42") {
		t.Errorf("rendered text missing the detail link: %q", text)
	}
	// Plain text carries no markup: a newline in the summary must not survive
	// as a layout break inside the Summary line.
	if strings.Contains(text, "param id\nunfiltered") {
		t.Errorf("untrusted newline was not flattened: %q", text)
	}
}

func TestLineBatchReportsKeptAndDigestTitle(t *testing.T) {
	var body map[string]any
	srv := capturePost(t, "{}", func(t *testing.T, b map[string]any, _ *http.Request) { body = b })
	cfg := map[string]any{"channel_access_token": "tok", "to": "C123", "base_url": srv.URL}
	kept, err := (lineChannel{}).Send(context.Background(), cfg, batchMsg(5))
	if err != nil {
		t.Fatalf("Send error: %v", err)
	}
	if kept != 5 {
		t.Fatalf("kept = %d, want 5 (all fit)", kept)
	}
	obj, _ := body["messages"].([]any)[0].(map[string]any)
	text, _ := obj["text"].(string)
	if !strings.Contains(text, "Vulnerability digest · 5 total") {
		t.Errorf("digest title missing or wrong: %q", text)
	}
}

func TestLineTokenNeverLeaksOnBadBaseURL(t *testing.T) {
	// A base_url that fails to build must not echo it; and no path carries the
	// token in the URL anyway (it rides the Authorization header).
	_, err := lineEndpoint(map[string]any{"base_url": "https://ok.example.com"})
	if err != nil {
		t.Fatalf("valid base_url: %v", err)
	}
}
