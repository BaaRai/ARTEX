package mcphttp

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Close must not wait out the (minutes-long) tool timeout on a server that
// never answers the session DELETE, and a second Close sends nothing.
func TestClientCloseBoundsSessionDelete(t *testing.T) {
	var deletes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deletes.Add(1)
		<-r.Context().Done() // never answer
	}))
	defer srv.Close()

	old := mcpCloseTimeout
	mcpCloseTimeout = 100 * time.Millisecond
	defer func() { mcpCloseTimeout = old }()

	c := &Client{url: srv.URL, http: &http.Client{}, sessionID: "session-1"}
	start := time.Now()
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Close took %v on a silent server; the DELETE is not bounded", elapsed)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if got := deletes.Load(); got != 1 {
		t.Fatalf("server saw %d DELETEs, want exactly 1", got)
	}
}
