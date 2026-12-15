package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

// countingForwardProxy is a minimal forward proxy: it counts every request and
// CONNECT it receives and forwards both, so a test can tell whether a request
// left through it.
func countingForwardProxy(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	hits := &atomic.Int64{}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method == http.MethodConnect {
			up, err := net.Dial("tcp", r.Host)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				up.Close()
				return
			}
			c, buf, err := hj.Hijack()
			if err != nil {
				up.Close()
				return
			}
			_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
			go func() { _, _ = io.Copy(up, buf); up.Close() }()
			go func() { _, _ = io.Copy(c, up); c.Close() }()
			return
		}
		out, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		out.Header = r.Header.Clone()
		resp, err := http.DefaultTransport.RoundTrip(out)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(proxy.Close)
	return proxy, hits
}

// With traffic capture on and a global proxy set, the launch fingerprint goes
// through the recording proxy: it leaves through global_proxy and the exchange
// is recorded. With capture off, the pinned direct route is kept and neither
// happens, even though global_proxy is still set.
func TestFingerprintTargetCaptureOnRoutesThroughRecordingProxyAndGlobalProxy(t *testing.T) {
	skipWithoutDSN(t)

	var targetHits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><head><title>Fingerprint Target</title></head><body>ok</body></html>`)
	}))
	t.Cleanup(target.Close)
	proxy, proxyHits := countingForwardProxy(t)

	recAddr := recordingProxyTestAddr(t)
	m, err := NewManager(t.TempDir(), recAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	if m.Traffic() == nil {
		t.Fatal("the manager has no traffic recorder")
	}
	if err := m.SetGlobalProxy(proxy.URL); err != nil {
		t.Fatalf("SetGlobalProxy(%s): %v", proxy.URL, err)
	}
	if err := m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.SetTrafficEnabled(false) })
	waitUntil(t, "recording proxy", func() bool {
		c, err := net.DialTimeout("tcp", recAddr, 100*time.Millisecond)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	})

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	off := false
	newTask := func(name string) *Task {
		t.Helper()
		task, err := m.CreateTaskWithOptions(name, "Check "+target.URL, db.TaskCreateOptions{TargetGate: &off})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
		tid, err := strconv.ParseInt(task.ID, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.assets.AddOperatorScope(tid, "cidr", "127.0.0.1/32", "test"); err != nil {
			t.Fatal(err)
		}
		return task
	}

	recordedBefore, err := m.Traffic().Count()
	if err != nil {
		t.Fatal(err)
	}
	fp, fid, err := s.FingerprintTarget(ctx, newTask("fp-capture-on"), target.URL+"/")
	if err != nil || fp == nil || fid <= 0 || fp.Title != "Fingerprint Target" {
		t.Fatalf("capture-on fingerprint: fp=%+v fid=%d err=%v", fp, fid, err)
	}
	if targetHits.Load() != 1 {
		t.Fatalf("target hits = %d, want 1", targetHits.Load())
	}
	if proxyHits.Load() == 0 {
		t.Fatal("global_proxy received nothing: the fingerprint bypassed it with capture on")
	}
	waitUntil(t, "recorded fingerprint exchange", func() bool {
		n, err := m.Traffic().Count()
		return err == nil && n > recordedBefore
	})

	// Capture off: the direct pinned route, no global proxy, nothing recorded.
	if err := m.SetTrafficEnabled(false); err != nil {
		t.Fatal(err)
	}
	proxyHitsBefore := proxyHits.Load()
	recordedBefore, err = m.Traffic().Count()
	if err != nil {
		t.Fatal(err)
	}
	fp, fid, err = s.FingerprintTarget(ctx, newTask("fp-capture-off"), target.URL+"/")
	if err != nil || fp == nil || fid <= 0 || fp.Title != "Fingerprint Target" {
		t.Fatalf("capture-off fingerprint: fp=%+v fid=%d err=%v", fp, fid, err)
	}
	if targetHits.Load() != 2 {
		t.Fatalf("target hits = %d, want 2", targetHits.Load())
	}
	if got := proxyHits.Load(); got != proxyHitsBefore {
		t.Fatalf("global_proxy hits went %d to %d with capture off, want the direct route", proxyHitsBefore, got)
	}
	// Recording is asynchronous; give a wrongly routed exchange time to land.
	time.Sleep(500 * time.Millisecond)
	if n, err := m.Traffic().Count(); err != nil || n != recordedBefore {
		t.Fatalf("recorded exchanges went %d to %d with capture off (err=%v), want no change", recordedBefore, n, err)
	}
}

// The capture-on transport against a real recording proxy whose upstream is a
// counting global proxy: plain HTTP and HTTPS requests both leave through the
// global proxy and are recorded. No database: the gate is off in the scope,
// as in the reporter's capture-on run.
func TestFingerprintTransportRecordsThroughGlobalProxy(t *testing.T) {
	var targetHits atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><head><title>Fingerprint Target</title></head><body>ok</body></html>`)
	})
	plain := httptest.NewServer(handler)
	t.Cleanup(plain.Close)
	secure := httptest.NewTLSServer(handler)
	t.Cleanup(secure.Close)
	proxy, proxyHits := countingForwardProxy(t)

	recAddr := recordingProxyTestAddr(t)
	rec, err := traffic.Open(t.TempDir(), recAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	if err := rec.SetUpstreamProxy(proxy.URL); err != nil {
		t.Fatal(err)
	}
	go func() { _ = rec.Start() }()
	waitUntil(t, "recording proxy", func() bool {
		c, err := net.DialTimeout("tcp", recAddr, 100*time.Millisecond)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	})

	s := &Server{m: &Manager{traffic: rec, trafficOn: true}}
	client := &http.Client{Transport: s.fingerprintTransport(nil), Timeout: 5 * time.Second}
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{
		TaskID: "1", Enabled: func() bool { return false },
	})
	// The recording proxy re-signs for the name asked for; an IP literal gets
	// a certificate without IP SANs, so the HTTPS leg asks for localhost.
	secureURL := strings.Replace(secure.URL, "127.0.0.1", "localhost", 1)
	for _, target := range []string{plain.URL + "/", secureURL + "/"} {
		before := proxyHits.Load()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET %s through the recording proxy: %v", target, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(body) == 0 {
			t.Fatalf("GET %s: status %d, body %q", target, resp.StatusCode, body)
		}
		if proxyHits.Load() == before {
			t.Fatalf("GET %s bypassed global_proxy", target)
		}
	}
	if targetHits.Load() != 2 {
		t.Fatalf("target hits = %d, want 2", targetHits.Load())
	}
	waitUntil(t, "both exchanges recorded", func() bool {
		n, err := rec.Count()
		return err == nil && n >= 2
	})
}

// The transport choice itself: capture on selects the recording proxy and its
// CA, capture off (or no manager) selects no proxy at all.
func TestFingerprintTransportProxySelection(t *testing.T) {
	rec, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	req, err := http.NewRequest(http.MethodGet, "http://target.example/", nil)
	if err != nil {
		t.Fatal(err)
	}

	on := &Server{m: &Manager{traffic: rec, trafficOn: true}}
	tr := on.fingerprintTransport(nil).tr
	if tr.Proxy == nil {
		t.Fatal("capture on: transport has no proxy")
	}
	pu, err := tr.Proxy(req)
	if err != nil || pu == nil || pu.String() != rec.ProxyAddr() {
		t.Fatalf("capture on: proxy = %v, err = %v, want %s", pu, err, rec.ProxyAddr())
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.RootCAs == nil {
		t.Fatal("capture on: transport does not trust the recording proxy CA")
	}
	if !tr.DisableKeepAlives {
		t.Fatal("capture on: recorded requests must not share a connection")
	}
	if tr.DialContext == nil {
		t.Fatal("capture on: transport has no pinned dialer")
	}

	for name, s := range map[string]*Server{
		"capture off": {m: &Manager{traffic: rec}},
		"no recorder": {m: &Manager{trafficOn: true}},
		"no manager":  {},
	} {
		tr := s.fingerprintTransport(nil).tr
		if tr.Proxy != nil {
			pu, err := tr.Proxy(req)
			if err != nil || pu != nil {
				t.Fatalf("%s: proxy = %v, err = %v, want direct", name, pu, err)
			}
		}
		if tr.DialContext == nil {
			t.Fatalf("%s: transport has no pinned dialer", name)
		}
	}

	// A recording proxy address that cannot be used fails closed rather than
	// dialling the target directly.
	bad, err := traffic.Open(t.TempDir(), "%zz")
	if err == nil {
		t.Cleanup(func() { _ = bad.Close() })
		tr := (&Server{m: &Manager{traffic: bad, trafficOn: true}}).fingerprintTransport(nil).tr
		if tr.Proxy == nil {
			t.Fatal("unusable recording proxy: transport has no proxy")
		}
		if pu, err := tr.Proxy(req); err == nil || pu != nil {
			t.Fatalf("unusable recording proxy: proxy = %v, err = %v, want a refusal", pu, err)
		}
	}
}

// The hop to the recording proxy is a configured platform endpoint, not a
// target: it is opened directly, the way the sandbox dialer opens it, and the
// gate decides only the upstream connection the pin hands it. Routing the hop
// through the gate's pinned dialer opened it with the gate's base dialer
// instead (a derived exemption dials the address as received through that
// dialer), so a base dialer with no route to the recorder refused the whole
// fingerprint before the gate ever decided the target. The environment proxy
// is not consulted on either leg.
func TestFingerprintTransportRecordingProxyHopIsDirect(t *testing.T) {
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		t.Setenv(key, "http://127.0.0.1:1")
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><head><title>Fingerprint Target</title></head><body>ok</body></html>`)
	}))
	t.Cleanup(target.Close)

	recAddr := recordingProxyTestAddr(t)
	rec, err := traffic.Open(t.TempDir(), recAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	go func() { _ = rec.Start() }()
	waitUntil(t, "recording proxy", func() bool {
		c, err := net.DialTimeout("tcp", recAddr, 100*time.Millisecond)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	})

	// The gate's base dialer has no route anywhere: nothing in this request
	// may be opened through it, the hop least of all.
	var baseDials atomic.Int64
	ic := intercept.New(nil)
	ic.SetBaseDialer(func(_ context.Context, network, addr string) (net.Conn, error) {
		baseDials.Add(1)
		return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("no route in the test dialer")}
	})

	s := &Server{m: &Manager{traffic: rec, trafficOn: true}}
	client := &http.Client{Transport: s.fingerprintTransport(nil), Timeout: 5 * time.Second}
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{
		TaskID: "1", Enabled: func() bool { return false }, Interceptor: ic,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET through the recording proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Fingerprint Target") {
		t.Fatalf("GET: status %d, body %q", resp.StatusCode, body)
	}
	if got := baseDials.Load(); got != 0 {
		t.Fatalf("the gate base dialer opened %d connection(s), want none", got)
	}
	waitUntil(t, "the exchange recorded", func() bool {
		n, err := rec.Count()
		return err == nil && n >= 1
	})
}
