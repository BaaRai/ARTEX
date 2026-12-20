package mcphttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Operator-supplied header names/values are validated before they reach the
// transport: a CR/LF could smuggle a second header line.
func TestNormalizeHeadersRejectsCRLFValue(t *testing.T) {
	if _, err := normalizeHeaders(map[string]string{"Authorization": "Bearer ok"}); err != nil {
		t.Fatalf("valid header rejected: %v", err)
	}
	for _, bad := range []map[string]string{
		{"Authorization": "Bearer x\r\nX-Injected: 1"},
		{"Authorization": "Bearer x\nX-Injected: 1"},
		{"Bad Name": "x"},
		{"Bad:Name": "x"},
	} {
		if _, err := normalizeHeaders(bad); err == nil {
			t.Fatalf("accepted invalid header %+v", bad)
		}
	}
	// A trailing space in the name is trimmed, not rejected (existing configs).
	if got, err := normalizeHeaders(map[string]string{"Authorization ": "Bearer ok"}); err != nil || got["Authorization"] != "Bearer ok" {
		t.Fatalf("trimmed header = %+v err=%v", got, err)
	}
}

// A legacy SSE POST honors the configured per-request timeout while the stream
// itself is long-lived.
func TestLegacyPOSTHonorsRequestTimeout(t *testing.T) {
	posted := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posted <- struct{}{}
		time.Sleep(300 * time.Millisecond)
	}))
	defer srv.Close()
	c := &Client{
		legacySSE:      true,
		messageURL:     srv.URL,
		http:           srv.Client(),
		headers:        map[string]string{},
		requestTimeout: 50 * time.Millisecond,
	}
	// The replacement-session admission gate is closed by default; open it so
	// the POST is actually attempted and the timeout path is exercised.
	c.streamAccepting.Store(true)
	start := time.Now()
	if err := c.notify(context.Background(), "notifications/initialized", nil); err == nil {
		t.Fatal("expected the POST to time out")
	}
	select {
	case <-posted:
	default:
		t.Fatal("the POST never reached the handler")
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("request timeout not applied: POST took %v", elapsed)
	}
}
