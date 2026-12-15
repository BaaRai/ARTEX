package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestBbotReconToolsEndToEnd(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/scans", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Seeds []string `json:"seeds"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if len(req.Seeds) != 1 || req.Seeds[0] != "example.com" {
			t.Errorf("seeds = %v", req.Seeds)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"id":"abc123","scan_name":"recon-x","status":"running","seeds":["example.com"]}`))
	})
	mux.HandleFunc("GET /v1/scans/abc123", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"abc123","scan_name":"recon-x","status":"done","seeds":["example.com"],"bytes":4}`))
	})
	mux.HandleFunc("GET /v1/scans/abc123/output", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("OUT\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	t.Setenv("ARTEX_BBOT_URL", srv.URL)

	base := t.TempDir()
	runDir := filepath.Join(base, "run")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.SetWorkBase(base)
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "7",
		ScopeDomains: []string{"example.com"},
	})

	res, err := ts.bbotRecon().Call(ctx, json.RawMessage(`{"seeds":["example.com"],"scan_name":"recon-x"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("start: %v %s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "abc123") {
		t.Fatalf("start result = %s", res.Flatten())
	}

	res, err = ts.bbotReconStatus().Call(ctx, json.RawMessage(`{"scan_id":"abc123","wait_seconds":0}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"status":"done"`) {
		t.Fatalf("status: %v %s", err, res.Flatten())
	}

	res, err = ts.bbotReconFetch().Call(ctx, json.RawMessage(`{"scan_id":"abc123"}`), &actool.ToolContext{WorkingDir: runDir})
	if err != nil || res.IsError {
		t.Fatalf("fetch: %v %s", err, res.Flatten())
	}
	got, err := os.ReadFile(filepath.Join(runDir, "bbot-output", "recon-x", "output.json"))
	if err != nil || string(got) != "OUT\n" {
		t.Fatalf("written output = %q, %v", got, err)
	}
}

func TestBbotReconRefusesOutOfScopeBeforeSidecar(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"id":"x","status":"running"}`))
	}))
	defer srv.Close()
	t.Setenv("ARTEX_BBOT_URL", srv.URL)

	ts := NewToolSet(nil, "")
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "7",
		ScopeDomains: []string{"example.com"},
	})
	res, err := ts.bbotRecon().Call(ctx, json.RawMessage(`{"seeds":["other.example"]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "not in the task's operator-approved scope") {
		t.Fatalf("out-of-scope result = %s", res.Flatten())
	}
	if called {
		t.Fatal("sidecar was called for an out-of-scope seed")
	}
}
