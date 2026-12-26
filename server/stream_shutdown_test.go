package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// shutdownWithOpenStream opens target as a browser tab does, stops the server
// the way cmd/artex does (cancel its context, then http.Server.Shutdown) and
// reports what Shutdown returned.
func shutdownWithOpenStream(t *testing.T, s *Server, stop context.CancelFunc, h http.HandlerFunc, target string) error {
	t.Helper()
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.requireAuth(h))
	defer srv.Close()
	req, err := http.NewRequestWithContext(t.Context(), "GET", srv.URL+target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := srv.Client().Do(req) // returns once the stream has sent its headers
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET %s: status %d body=%s", target, resp.StatusCode, body)
	}
	stop()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	return srv.Config.Shutdown(ctx)
}

// An open event stream must end with the server. http.Server.Shutdown waits for
// active requests, so a stream that ignores the stop holds it until the
// deadline and turns a normal stop into a failed one.
func TestOpenStreamsDoNotBlockShutdown(t *testing.T) {
	for _, c := range []struct {
		name, target string
		h            func(*Server) http.HandlerFunc
	}{
		{"logs", "/api/logs/stream", func(s *Server) http.HandlerFunc { return s.streamLogs }},
		{"browser", "/api/browser/stream", func(s *Server) http.HandlerFunc { return s.browserStream }},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			s := &Server{ctx: ctx, jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
			s.browser = newSharedBrowser(ctx, sharedBrowserConfig{})
			if err := shutdownWithOpenStream(t, s, stop, c.h(s), c.target); err != nil {
				t.Errorf("shutdown with the stream open: %v", err)
			}
		})
	}
}

// A client that stops reading blocks the handler inside a write, where it cannot see
// that the server stops.
func TestStalledStreamDoesNotBlockShutdown(t *testing.T) {
	sink := &logSinkT{cap: 64}
	for range sink.cap {
		sink.add(LogLine{Text: strings.Repeat("x", 1<<20)}) // more than the socket buffers hold
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	s := &Server{ctx: ctx, jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	h := func(w http.ResponseWriter, r *http.Request) { s.streamLogsFrom(w, r, sink) }
	if err := shutdownWithOpenStream(t, s, stop, h, "/api/logs/stream"); err != nil {
		t.Errorf("shutdown with a client that does not read: %v", err)
	}
}

func TestOpenActivityStreamDoesNotBlockShutdown(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("activity stream shutdown", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
		t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	if err := shutdownWithOpenStream(t, s, stop, s.streamActivity, "/api/activity/stream?task="+task.ID); err != nil {
		t.Errorf("shutdown with the stream open: %v", err)
	}
}
