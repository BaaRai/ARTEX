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

// A legacy call that loses the race to the stream sweep must be refused at
// registration, not left waiting on a response the old stream can no longer
// deliver.
func TestRegisterPendingRefusesAfterSweep(t *testing.T) {
	c := &Client{pending: map[int]chan *rpcResponse{}}
	c.streamAccepting.Store(true)

	// Hold the lock as the reader does while it closes admission and swaps
	// the pending map.
	c.pendingMu.Lock()
	done := make(chan error, 1)
	go func() {
		_, _, err := c.registerPending(context.Background(), 7)
		done <- err
	}()
	// The goroutine can only register once the lock is released; the sweep
	// wins first.
	c.streamAccepting.Store(false)
	c.pending = map[int]chan *rpcResponse{}
	c.pendingMu.Unlock()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("registered after the sweep")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("registerPending blocked")
	}
	if len(c.pending) != 0 {
		t.Fatalf("pending = %v after a refused registration", c.pending)
	}

	c.streamAccepting.Store(true)
	if _, _, err := c.registerPending(context.Background(), 8); err != nil {
		t.Fatalf("admitted registration failed: %v", err)
	}
	if _, ok := c.pending[8]; !ok {
		t.Fatal("admitted call not registered")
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
