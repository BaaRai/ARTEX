package validators

import (
	"context"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

// An open redirect is not SSRF: /go?url=X answers 302 to X without the server
// fetching anything. Following it made the validator itself dial the
// blackhole, hang, and "confirm"; the redirect is returned instead.
func TestValidateSSRFDoesNotFollowOpenRedirect(t *testing.T) {
	var okHits atomic.Int32
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			okHits.Add(1)
			_, _ = w.Write([]byte("landing"))
			return
		}
		http.Redirect(w, r, r.URL.Query().Get("url"), http.StatusFound)
	})
	snap := getSnapshot(cs.URL + "/go?url=" + url.QueryEscape(cs.URL+"/ok"))
	res := ValidateSSRF(context.Background(), testClient(), snap)
	if res.Outcome != Refuted {
		t.Fatalf("outcome=%q ev=%v; want refuted (an open redirect is not a server-side fetch)", res.Outcome, res.Evidence)
	}
	if n := okHits.Load(); n != 0 {
		t.Fatalf("validator followed the recorded redirect %d times", n)
	}
}

// A target whose normal answer already takes 3.1s cannot attribute a hang on
// the 3s probe timeout to the blackhole: inconclusive, not confirmed.
func TestValidateSSRFTimeoutOnSlowBaselineIsInconclusive(t *testing.T) {
	c := &callCounter{f: func(i int, _ *http.Request) (*Capture, error) {
		if i < 3 { // clean replay x2 + baseline
			return &Capture{Status: 200, Body: []byte("fetched"), Latency: 3100 * time.Millisecond}, nil
		}
		return nil, context.DeadlineExceeded
	}}
	res := ValidateSSRF(context.Background(), c, getSnapshot("http://x.test/fetch?url=https://example.com/"))
	if res.Outcome != Inconclusive {
		t.Fatalf("outcome=%q ev=%v; want inconclusive (baseline slower than the probe timeout)", res.Outcome, res.Evidence)
	}
}
