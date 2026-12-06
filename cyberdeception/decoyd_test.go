package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newTestSink(alert, isolate string) *sink {
	return &sink{
		client:       &http.Client{Timeout: 2 * time.Second},
		alertWebhook: alert,
		isolateURL:   isolate,
		seen:         make(map[string]time.Time),
	}
}

func TestBaitHitAlertsAndReturnsInertBody(t *testing.T) {
	var alerts int32
	var got detection
	alertSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&alerts, 1)
		_ = json.NewDecoder(r.Body).Decode(&got)
	}))
	defer alertSrv.Close()

	srv := httptest.NewServer(newHandler(newTestSink(alertSrv.URL, "")))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/.git/config")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bait path status = %d, want 200", resp.StatusCode)
	}
	// Body must be inert: no shell/exec/pickle markers that could run anywhere.
	for _, bad := range []string{"exec(", "import ", "os.system", "/bin/sh", "__reduce__"} {
		if strings.Contains(string(body), bad) {
			t.Fatalf("decoy body contains executable-looking token %q", bad)
		}
	}
	// Alert is fired asynchronously.
	waitFor(t, func() bool { return atomic.LoadInt32(&alerts) == 1 })
	if got.Signal != "decoy_bait_hit" || got.Path != "/.git/config" {
		t.Fatalf("bad detection: %+v", got)
	}
}

func TestNonBaitPathIsNotAlerted(t *testing.T) {
	var alerts int32
	alertSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&alerts, 1)
	}))
	defer alertSrv.Close()

	srv := httptest.NewServer(newHandler(newTestSink(alertSrv.URL, "")))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/index.html")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("non-bait path status = %d, want 404", resp.StatusCode)
	}
	time.Sleep(100 * time.Millisecond)
	if atomic.LoadInt32(&alerts) != 0 {
		t.Fatalf("non-bait path raised %d alerts, want 0", alerts)
	}
}

func TestIsolateCalledOncePerSource(t *testing.T) {
	var isolates int32
	isoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&isolates, 1)
	}))
	defer isoSrv.Close()

	srv := httptest.NewServer(newHandler(newTestSink("", isoSrv.URL)))
	defer srv.Close()

	for i := 0; i < 3; i++ {
		resp, err := http.Get(srv.URL + "/.env.bak")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	// Same source (loopback) across 3 hits -> exactly one isolate call.
	waitFor(t, func() bool { return atomic.LoadInt32(&isolates) == 1 })
	time.Sleep(100 * time.Millisecond)
	if n := atomic.LoadInt32(&isolates); n != 1 {
		t.Fatalf("isolate called %d times, want 1 (deduped per source)", n)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met before deadline")
}
