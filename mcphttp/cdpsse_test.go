package mcphttp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestCDPRoundTripSSE drives the real chromiumRT.RoundTrip against a live SSE
// endpoint and reads the piped body, so the streaming path can be diagnosed.
func TestCDPRoundTripSSE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		fl := w.(http.Flusher)
		t.Logf("SERVER: GET %s", r.URL.Path)
		for i := 0; i < 3; i++ {
			_, _ = io.WriteString(w, "event: message\ndata: chunk-"+string(rune('0'+i))+"\n\n")
			fl.Flush()
			time.Sleep(200 * time.Millisecond)
		}
		// keep open a bit then close
		time.Sleep(400 * time.Millisecond)
	}))
	defer srv.Close()
	t.Logf("sse target = %s", srv.URL)

	rt := newChromiumRT(func() string { return "" }, false, nil)
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/sse", nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Errorf("RoundTrip: %v", err)
			return
		}
		t.Logf("RoundTrip returned: status=%d ct=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
		body, _ := io.ReadAll(resp.Body)
		t.Logf("BODY (%d bytes): %q", len(body), string(body))
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("RoundTrip/body read hung 20s")
	}
}