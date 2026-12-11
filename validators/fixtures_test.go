package validators

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// countingServer wraps a fake target and counts every request it receives, so
// tests can assert the probe ceiling end to end.
type countingServer struct {
	*httptest.Server
	hits atomic.Int32
}

func countingTarget(t *testing.T, h http.HandlerFunc) *countingServer {
	cs := &countingServer{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cs.hits.Add(1)
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	cs.Server = srv
	return cs
}

// getSnapshot is the minimal MITM snapshot shape a captured GET request yields
// (method + URL; no headers/body).
func getSnapshot(url string) Snapshot {
	return Snapshot{Method: http.MethodGet, URL: url}
}
