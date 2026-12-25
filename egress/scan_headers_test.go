package egress

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

func TestTransportAppliesScanHeadersWhenOff(t *testing.T) {
	t.Setenv("ARTEX_SCAN_HEADERS", "X-Scanner: artex; X-Program: bounty-1")
	g := New(Profile{Name: "off"})

	var gotScanner, gotProgram string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotScanner = r.Header.Get("X-Scanner")
		gotProgram = r.Header.Get("X-Program")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	tr := g.Transport("http", nil)

	// Unscoped request does not receive scan headers.
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if _, err := tr.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if gotScanner != "" || gotProgram != "" {
		t.Fatalf("unscoped request got scan headers: %q %q", gotScanner, gotProgram)
	}

	// Task-scoped request receives scan headers even when noise profile is off.
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "99"})
	req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	if _, err := tr.RoundTrip(req2); err != nil {
		t.Fatal(err)
	}
	if gotScanner != "artex" || gotProgram != "bounty-1" {
		t.Fatalf("task-scoped request got %q / %q, want artex / bounty-1", gotScanner, gotProgram)
	}
}
