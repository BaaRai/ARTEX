package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSharedBrowserUserAgentValidation(t *testing.T) {
	b := newSharedBrowser(context.Background(), sharedBrowserConfig{})
	for _, bad := range []string{"a\r\nX-Injected: 1", "caf\u00e9", strings.Repeat("a", maxUserAgentLen+1)} {
		if err := b.SetUserAgent(context.Background(), bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := b.SetUserAgent(context.Background(), "  Test/1.0  "); err != nil {
		t.Fatal(err)
	}
	if got := b.Status().UserAgent; got != "Test/1.0" {
		t.Fatalf("status User-Agent = %q", got)
	}
}

// Drives a real Chromium: set ARTEX_TEST_CHROMIUM to its path.
func TestSharedBrowserUserAgentLive(t *testing.T) {
	exe := os.Getenv("ARTEX_TEST_CHROMIUM")
	if exe == "" {
		t.Skip("ARTEX_TEST_CHROMIUM not set")
	}
	var mu sync.Mutex
	seen := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = r.UserAgent()
		mu.Unlock()
		body := ""
		switch r.URL.Path {
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			body = `<script>fetch("/fetch"+location.search); new Worker("/w.js")</script>`
		case "/w.js":
			w.Header().Set("Content-Type", "text/javascript")
			body = `fetch("/worker")`
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	b := newSharedBrowser(ctx, sharedBrowserConfig{Executable: exe, ProfileDir: t.TempDir()})
	defer b.Stop()
	if err := b.Ensure(ctx, "operator", "", "", ""); err != nil {
		t.Fatal(err)
	}
	waitFor := func(path string) string {
		for range 100 {
			mu.Lock()
			ua, ok := seen[path]
			mu.Unlock()
			if ok {
				return ua
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("no request for %s", path)
		return ""
	}
	visit := func(action string) {
		mu.Lock()
		clear(seen)
		mu.Unlock()
		if err := b.Navigate(ctx, action, srv.URL+"/page"); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(time.Second)

	for _, ua := range []string{"First/1.0", "Second/2.0"} {
		if err := b.SetUserAgent(ctx, ua); err != nil {
			t.Fatal(err)
		}
		for _, action := range []string{"goto", "new_tab"} {
			visit(action)
			waitFor("/fetch")
			// The popup blocker wants a user gesture.
			sid, conn, _, _, err := b.viewedSession(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Call(ctx, sid, "Runtime.evaluate", map[string]any{"expression": `window.open("/popup")`, "userGesture": true}); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{"/page", "/fetch", "/worker", "/popup"} {
				if got := waitFor(path); got != ua {
					t.Errorf("%s %s: User-Agent = %q, want %q", action, path, got, ua)
				}
			}
		}
	}
	if err := b.SetUserAgent(ctx, ""); err != nil {
		t.Fatal(err)
	}
	visit("new_tab")
	if got := waitFor("/page"); !strings.Contains(got, "Chrome/") {
		t.Errorf("after reset: User-Agent = %q", got)
	}
}
