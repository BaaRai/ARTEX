package intercept

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseScanHeaders(t *testing.T) {
	h, err := ParseScanHeaders("X-Scanner: artex; X-Bug-Bounty-User: researcher\nX-Org: acme")
	if err != nil {
		t.Fatalf("ParseScanHeaders error = %v", err)
	}
	if got := h.Get("X-Scanner"); got != "artex" {
		t.Fatalf("X-Scanner = %q, want artex", got)
	}
	if got := h.Get("X-Bug-Bounty-User"); got != "researcher" {
		t.Fatalf("X-Bug-Bounty-User = %q, want researcher", got)
	}
	if got := h.Get("X-Org"); got != "acme" {
		t.Fatalf("X-Org = %q, want acme", got)
	}
}

func TestParseScanHeadersRejectsInvalidAndReserved(t *testing.T) {
	cases := []string{
		"X-Bad\x00Name: val",
		"X-Scanner: val\x00injected",
		"X-Scanner: val\rinjected",
		"Host: evil.example",
		"Content-Length: 10",
		"Transfer-Encoding: chunked",
		"Proxy-Authorization: secret",
		"Connection: close",
		"X-Dup: a; x-dup: b",
		"MissingColon",
		"X-Empty:   ",
	}
	for _, raw := range cases {
		if _, err := ParseScanHeaders(raw); err == nil {
			t.Errorf("ParseScanHeaders(%q) = nil error, want rejection", raw)
		}
	}
}

func TestApplyScanHeadersScopeAndPrecedence(t *testing.T) {
	headers, err := ParseScanHeaders("X-Scanner: artex; X-Researcher: alice")
	if err != nil {
		t.Fatal(err)
	}

	// Unscoped request (e.g., LLM/webhook/telemetry): must not receive scan headers.
	unscoped := httptest.NewRequest(http.MethodGet, "https://api.openai.com/v1/chat", nil)
	if got, applied := ApplyScanHeaders(unscoped, headers); applied || got.Header.Get("X-Scanner") != "" {
		t.Fatalf("unscoped request received scan headers: applied=%v header=%q", applied, got.Header.Get("X-Scanner"))
	}

	// Conversation-only scope: must not receive scan headers.
	convCtx := WithTargetScope(context.Background(), TargetScope{ConversationID: 7})
	convReq := httptest.NewRequest(http.MethodGet, "https://example.com", nil).WithContext(convCtx)
	if got, applied := ApplyScanHeaders(convReq, headers); applied || got.Header.Get("X-Scanner") != "" {
		t.Fatalf("conversation request received scan headers: applied=%v", applied)
	}

	// Task-scoped request: applies missing headers without mutating explicit ones.
	taskCtx := WithTargetScope(context.Background(), TargetScope{TaskID: "42"})
	taskReq := httptest.NewRequest(http.MethodGet, "https://target.example", nil).WithContext(taskCtx)
	taskReq.Header.Set("X-Researcher", "explicit-override")
	got, applied := ApplyScanHeaders(taskReq, headers)
	if !applied {
		t.Fatal("task request did not apply scan headers")
	}
	if got.Header.Get("X-Scanner") != "artex" {
		t.Fatalf("X-Scanner = %q, want artex", got.Header.Get("X-Scanner"))
	}
	if got.Header.Get("X-Researcher") != "explicit-override" {
		t.Fatalf("explicit header overwritten: %q", got.Header.Get("X-Researcher"))
	}
	if taskReq.Header.Get("X-Scanner") != "" {
		t.Fatal("original request mutated")
	}

	// Non-canonical explicit header key must also take precedence (case-insensitive).
	nonCanonReq := httptest.NewRequest(http.MethodGet, "https://target.example", nil).WithContext(taskCtx)
	nonCanonReq.Header["x-scanner"] = []string{"custom-non-canonical"}
	got2, applied2 := ApplyScanHeaders(nonCanonReq, headers)
	if !applied2 {
		t.Fatal("expected X-Researcher to still be applied")
	}
	if vals := got2.Header["x-scanner"]; len(vals) != 1 || vals[0] != "custom-non-canonical" {
		t.Fatalf("non-canonical x-scanner = %v, want [custom-non-canonical]", vals)
	}
	if _, canonicalAdded := got2.Header["X-Scanner"]; canonicalAdded {
		t.Fatalf("canonical X-Scanner added alongside non-canonical x-scanner: %v", got2.Header)
	}
	if got2.Header.Get("X-Researcher") != "alice" {
		t.Fatalf("X-Researcher = %q, want alice", got2.Header.Get("X-Researcher"))
	}
}
