package main

import (
	"encoding/json"
	"fmt"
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
		seen:          make(map[string]time.Time),
		seenTTL:       time.Hour,
		maxSeen:       1000,
		sweepInterval: time.Minute,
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

func TestClientIPIgnoresSpoofedXFFFromUntrustedPeer(t *testing.T) {
	s := newTestSink("", "")
	r := httptest.NewRequest(http.MethodGet, "/.git/config", nil)
	r.RemoteAddr = "203.0.113.9:4444"
	r.Header.Set("X-Forwarded-For", "8.8.8.8") // attacker tries to frame 8.8.8.8
	if got := s.clientIP(r); got != "203.0.113.9" {
		t.Fatalf("clientIP = %q, want socket peer 203.0.113.9 (XFF must be ignored)", got)
	}
}

func TestClientIPHonorsXFFOnlyFromTrustedProxy(t *testing.T) {
	nets, err := parseCIDRs("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	s := newTestSink("", "")
	s.trustedProxies = nets
	r := httptest.NewRequest(http.MethodGet, "/.git/config", nil)
	r.RemoteAddr = "10.0.0.1:5555"                               // trusted proxy
	r.Header.Set("X-Forwarded-For", "203.0.113.7, 10.0.0.1")     // real client, then proxy
	if got := s.clientIP(r); got != "203.0.113.7" {
		t.Fatalf("clientIP = %q, want right-most non-proxy 203.0.113.7", got)
	}
}

func TestAuthorizationHeaderIsRedacted(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/.env.bak", nil)
	r.Header.Set("Authorization", "Bearer super-secret-token-value")
	h := interestingHeaders(r)
	got := h["Authorization"]
	if strings.Contains(got, "super-secret-token-value") {
		t.Fatalf("raw token leaked in headers: %q", got)
	}
	if !strings.HasPrefix(got, "Bearer <redacted:") {
		t.Fatalf("redaction format = %q, want scheme + fingerprint", got)
	}
}

func TestShouldIsolateBoundedAndNoFailOpen(t *testing.T) {
	s := newTestSink("", "")
	s.maxSeen = 10
	for i := 0; i < 100; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		if !s.shouldIsolate(ip) {
			t.Fatalf("first-seen %s should isolate", ip)
		}
	}
	if len(s.seen) > s.maxSeen {
		t.Fatalf("seen map grew past cap: %d > %d", len(s.seen), s.maxSeen)
	}
	// A just-recorded source must still de-dupe — the cap must not fail open.
	ip := "203.0.113.200"
	if !s.shouldIsolate(ip) {
		t.Fatalf("new ip should isolate once")
	}
	if s.shouldIsolate(ip) {
		t.Fatalf("same ip within TTL must not isolate again (fail-open regression)")
	}
}

func TestRedactURLDropsSecrets(t *testing.T) {
	got := redactURL("https://user:pass@hooks.example.com/services/T0/B0?token=supersecret")
	if got != "https://hooks.example.com" {
		t.Fatalf("redactURL = %q, want scheme://host only", got)
	}
	for _, bad := range []string{"pass", "token", "supersecret", "/services"} {
		if strings.Contains(got, bad) {
			t.Fatalf("redactURL leaked %q: %s", bad, got)
		}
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
