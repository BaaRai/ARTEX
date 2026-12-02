package mitredata

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestLoadFileDownloadsAndCaches(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(EnvDataDir, dir)
	t.Setenv(EnvOffline, "")

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	got, err := LoadFile("sample.json", srv.URL+"/sample.json")
	if err != nil {
		t.Fatalf("first LoadFile: %v", err)
	}
	if string(got) != `{"ok":true}` {
		t.Fatalf("got %q", got)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 HTTP hit, got %d", hits.Load())
	}

	// Second call must hit the local disk cache even in offline mode.
	t.Setenv(EnvOffline, "1")
	got2, err := LoadFile("sample.json", srv.URL+"/sample.json")
	if err != nil {
		t.Fatalf("cached LoadFile: %v", err)
	}
	if string(got2) != `{"ok":true}` || hits.Load() != 1 {
		t.Fatalf("expected cached hit, got %q hits=%d", got2, hits.Load())
	}
	if _, err := os.Stat(filepath.Join(dir, "sample.json")); err != nil {
		t.Fatalf("cache file missing: %v", err)
	}
}

func TestLoadFileOfflineMissFails(t *testing.T) {
	t.Setenv(EnvDataDir, t.TempDir())
	t.Setenv(EnvOffline, "1")
	if _, err := LoadFile("missing.json", "http://127.0.0.1:0/missing.json"); err == nil {
		t.Fatal("expected error when offline and uncached")
	}
}
