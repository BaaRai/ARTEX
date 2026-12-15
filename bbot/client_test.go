package bbot

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientNotConfigured(t *testing.T) {
	c := New("", "")
	if c.Configured() {
		t.Fatal("empty URL reported configured")
	}
	if _, err := c.Health(context.Background()); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("health error = %v, want ErrNotConfigured", err)
	}
	if _, err := c.Start(context.Background(), ScanRequest{Seeds: []string{"example.com"}}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("start error = %v, want ErrNotConfigured", err)
	}
}

func TestClientRoundTrip(t *testing.T) {
	var gotAuth string
	var startReq ScanRequest
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		gotAuth = ""
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"version":"0.1.0","bbot_version":"3.1.0","busy":false}`))
	})
	mux.HandleFunc("POST /v1/scans", func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&startReq)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"id":"abc123","scan_name":"recon-1","status":"running","seeds":["example.com"],"started_at":"2026-01-01T00:00:00Z"}`))
	})
	mux.HandleFunc("GET /v1/scans/abc123", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"abc123","scan_name":"recon-1","status":"done","seeds":["example.com"],"bytes":3}`))
	})
	mux.HandleFunc("GET /v1/scans", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"scans":[{"id":"abc123","status":"done"}]}`))
	})
	mux.HandleFunc("GET /v1/scans/abc123/output", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("one\ntwo\nthree\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New(srv.URL, "secret")
	h, err := c.Health(context.Background())
	if err != nil || !h.OK || h.BbotVersion != "3.1.0" {
		t.Fatalf("health = %+v, %v", h, err)
	}
	s, err := c.Start(context.Background(), ScanRequest{Seeds: []string{"example.com"}, Preset: "passive"})
	if err != nil || s.ID != "abc123" || s.Status != "running" {
		t.Fatalf("start = %+v, %v", s, err)
	}
	if gotAuth != "Bearer secret" {
		t.Fatalf("auth header = %q", gotAuth)
	}
	if len(startReq.Seeds) != 1 || startReq.Seeds[0] != "example.com" || startReq.Preset != "passive" {
		t.Fatalf("start request = %+v", startReq)
	}
	done, err := c.Scan(context.Background(), "abc123")
	if err != nil || !done.Terminal() || done.Status != "done" {
		t.Fatalf("scan = %+v, %v", done, err)
	}
	list, err := c.Scans(context.Background(), 5)
	if err != nil || len(list) != 1 || list[0].ID != "abc123" {
		t.Fatalf("scans = %+v, %v", list, err)
	}
	out, err := c.Output(context.Background(), "abc123")
	if err != nil || string(out) != "one\ntwo\nthree\n" {
		t.Fatalf("output = %q, %v", out, err)
	}
}

func TestClientRejectsBadIDs(t *testing.T) {
	c := New("http://127.0.0.1:1", "")
	if _, err := c.Scan(context.Background(), "../etc/passwd"); err == nil {
		t.Fatal("path traversal id accepted")
	}
	if _, err := c.Output(context.Background(), "a/b"); err == nil {
		t.Fatal("slash id accepted")
	}
}

func TestScanTerminal(t *testing.T) {
	for _, tc := range []struct {
		status string
		want   bool
	}{{"running", false}, {"queued", false}, {"done", true}, {"failed", true}, {"cancelled", true}, {" DONE ", true}} {
		if got := (Scan{Status: tc.status}).Terminal(); got != tc.want {
			t.Errorf("Terminal(%q) = %v, want %v", tc.status, got, tc.want)
		}
	}
}
