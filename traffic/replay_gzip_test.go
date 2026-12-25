package traffic

import (
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Replaying a captured request keeps its Accept-Encoding; the response shown
// to the operator must still be readable.
func TestReplayRawIsReadable(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		io.WriteString(gz, "<h1>Welcome admin</h1>")
		gz.Close()
	}))
	defer target.Close()
	tr, _, _ := startProxy(t)
	res, err := tr.Replay(context.Background(), ReplayRequest{Method: "GET", URL: target.URL,
		Headers: []ReplayHeader{{Name: "Accept-Encoding", Value: "gzip, deflate, br"}}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Raw, "Welcome admin") {
		t.Fatalf("replay response is unreadable: %q", res.Raw)
	}
}
