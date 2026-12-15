package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func bbotTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"version":"0.1.0","bbot_version":"3.1.0","busy":false}`))
	})
	mux.HandleFunc("GET /v1/scans", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"scans":[{"id":"abc123","status":"done"}]}`))
	})
	mux.HandleFunc("POST /v1/scans", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Seeds []string `json:"seeds"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if len(req.Seeds) != 1 {
			t.Errorf("seeds = %v", req.Seeds)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"id":"abc123","scan_name":"recon","status":"running"}`))
	})
	mux.HandleFunc("GET /v1/scans/abc123", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"abc123","scan_name":"recon","status":"done"}`))
	})
	mux.HandleFunc("GET /v1/scans/abc123/output", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("OUT\n"))
	})
	return httptest.NewServer(mux)
}

func TestBbotAPIHandlers(t *testing.T) {
	srv := bbotTestServer(t)
	defer srv.Close()
	t.Setenv("ARTEX_BBOT_URL", srv.URL)
	s := &Server{}

	{
		rec := httptest.NewRecorder()
		s.bbotHealth(rec, httptest.NewRequest(http.MethodGet, "/api/bbot/health", nil))
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "3.1.0") {
			t.Fatalf("health %d %s", rec.Code, rec.Body.String())
		}
	}
	{
		rec := httptest.NewRecorder()
		s.bbotScans(rec, httptest.NewRequest(http.MethodGet, "/api/bbot/scans", nil))
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "abc123") {
			t.Fatalf("scans %d %s", rec.Code, rec.Body.String())
		}
	}
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/bbot/scans", strings.NewReader(`{"seeds":["example.com"]}`))
		s.bbotStart(rec, req)
		if rec.Code != 202 || !strings.Contains(rec.Body.String(), "abc123") {
			t.Fatalf("start %d %s", rec.Code, rec.Body.String())
		}
	}
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/bbot/scans/abc123", nil)
		req.SetPathValue("id", "abc123")
		s.bbotScan(rec, req)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "done") {
			t.Fatalf("scan %d %s", rec.Code, rec.Body.String())
		}
	}
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/bbot/scans/abc123/output", nil)
		req.SetPathValue("id", "abc123")
		s.bbotOutput(rec, req)
		if rec.Code != 200 || rec.Body.String() != "OUT\n" {
			t.Fatalf("output %d %q", rec.Code, rec.Body.String())
		}
	}
}

func TestBbotAPINotConfigured(t *testing.T) {
	t.Setenv("ARTEX_BBOT_URL", "")
	s := &Server{}
	rec := httptest.NewRecorder()
	s.bbotHealth(rec, httptest.NewRequest(http.MethodGet, "/api/bbot/health", nil))
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), "not configured") {
		t.Fatalf("health %d %s", rec.Code, rec.Body.String())
	}
}
