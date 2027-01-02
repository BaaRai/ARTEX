package sandbox

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/ratecap"
)

// frozen returns a clock stuck at one instant, so a run's buckets never refill
// during a test and the burst admits exactly its size with no real sleeping.
func frozen() func() time.Time {
	t := time.Unix(0, 0)
	return func() time.Time { return t }
}

// rateProxy serves an egress proxy on policy 127.0.0.0/8 with cap enforced. It
// returns a byte-echo target (for CONNECT and SOCKS5) and an HTTP origin that
// counts the requests that reach it (for plain HTTP and the "never reaches the
// target" check). The rate cap is set before the listeners serve, so -race sees
// no write to the field concurrent with a handler read.
func rateProxy(t *testing.T, cap ratecap.RateCap, now func() time.Time) (httpAddr, socksAddr, echo, origin, logPath string, originHits *atomic.Int64) {
	t.Helper()
	logPath = filepath.Join(t.TempDir(), "egress.jsonl")
	pol, err := NewEgressPolicy("rate", nil, []string{"127.0.0.0/8"}, NewEgressLogger("rate", logPath, io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	listen := func() net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln
	}
	echoLn := listen()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	originHits = &atomic.Int64{}
	originLn := listen()
	originSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		io.WriteString(w, "ok")
	})}
	go func() { _ = originSrv.Serve(originLn) }()
	t.Cleanup(func() { originSrv.Close() })

	p := NewEgressProxy(pol)
	if !cap.Off() {
		p.Rate = ratecap.NewRunLimiter(cap, now)
	}
	h, s := listen(), listen()
	go func() { _ = p.httpServer.Serve(h) }()
	t.Cleanup(func() { p.httpServer.Close() })
	go func() { _ = p.ServeSOCKS5(context.Background(), s) }()
	return h.Addr().String(), s.Addr().String(), echoLn.Addr().String(), originLn.Addr().String(), logPath, originHits
}

// plainGET sends one plain-HTTP GET through the proxy and returns the status.
func plainGET(t *testing.T, proxyAddr, origin string) (int, http.Header) {
	t.Helper()
	c := dialT(t, proxyAddr)
	fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", origin, origin)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, resp.Header
}

// mutationProxy serves an egress proxy on policy 127.0.0.0/8 with a mutation
// guard set, and an HTTP origin that counts the requests that reach it.
func mutationProxy(t *testing.T, mc ratecap.MutationCap, now func() time.Time) (httpAddr, origin, logPath string, originHits *atomic.Int64) {
	t.Helper()
	logPath = filepath.Join(t.TempDir(), "egress.jsonl")
	pol, err := NewEgressPolicy("mut", nil, []string{"127.0.0.0/8"}, NewEgressLogger("mut", logPath, io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	listen := func() net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln
	}
	originHits = &atomic.Int64{}
	originLn := listen()
	originSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		io.WriteString(w, "ok")
	})}
	go func() { _ = originSrv.Serve(originLn) }()
	t.Cleanup(func() { originSrv.Close() })

	p := NewEgressProxy(pol)
	if !mc.Off() {
		p.Mutation = ratecap.NewMutationGuard(mc, now)
	}
	h := listen()
	go func() { _ = p.httpServer.Serve(h) }()
	t.Cleanup(func() { p.httpServer.Close() })
	return h.Addr().String(), originLn.Addr().String(), logPath, originHits
}

func TestEgressMutationPausesLoopPlainHTTP(t *testing.T) {
	// Max 2 state-changing requests per endpoint; the third is held.
	httpAddr, origin, logPath, hits := mutationProxy(t, ratecap.MutationCap{Window: time.Minute, Max: 2, Pause: 5 * time.Minute}, frozen())

	for i := 0; i < 2; i++ {
		if code, _ := plainDELETE(t, httpAddr, origin, "/x"); code != http.StatusOK {
			t.Fatalf("DELETE %d: %d, want 200", i, code)
		}
	}
	code, hdr := plainDELETE(t, httpAddr, origin, "/x")
	if code != http.StatusTooManyRequests {
		t.Fatalf("third DELETE: %d, want 429", code)
	}
	if hdr.Get("Retry-After") == "" {
		t.Error("paused DELETE: no Retry-After header")
	}
	if got := hits.Load(); got != 2 {
		t.Errorf("origin saw %d DELETEs, want 2: a paused request reached the target", got)
	}
	// GET on the same endpoint still goes while DELETE is paused.
	if code, _ := plainGET(t, httpAddr, origin); code != http.StatusOK {
		t.Fatalf("GET while DELETE paused: %d, want 200", code)
	}
	raw, _ := os.ReadFile(logPath)
	if n := strings.Count(string(raw), `"mutation_paused"`); n != 1 {
		t.Errorf("%d mutation_paused audit lines, want 1:\n%s", n, raw)
	}
}

func plainDELETE(t *testing.T, proxyAddr, origin, path string) (int, http.Header) {
	t.Helper()
	c := dialT(t, proxyAddr)
	fmt.Fprintf(c, "DELETE http://%s%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", origin, path, origin)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, resp.Header
}

func TestEgressRatePlainHTTPBurstThenRefuse(t *testing.T) {
	// Run-wide burst of 2, frozen clock, no waiting: the third request is refused
	// and never reaches the origin.
	httpAddr, _, _, origin, logPath, hits := rateProxy(t, ratecap.RateCap{RunRPS: 1, RunBurst: 2, MaxWait: 0}, frozen())
	for i := 0; i < 2; i++ {
		if code, _ := plainGET(t, httpAddr, origin); code != http.StatusOK {
			t.Fatalf("request %d: status %d, want 200", i, code)
		}
	}
	code, hdr := plainGET(t, httpAddr, origin)
	if code != http.StatusTooManyRequests {
		t.Fatalf("over-cap request: status %d, want 429", code)
	}
	if hdr.Get("Retry-After") == "" {
		t.Error("over-cap request: no Retry-After header")
	}
	if got := hits.Load(); got != 2 {
		t.Errorf("origin saw %d requests, want 2: a refused request reached the target", got)
	}
	raw, _ := os.ReadFile(logPath)
	if n := strings.Count(string(raw), `"rate_limited"`); n != 1 {
		t.Errorf("%d rate_limited audit lines, want 1:\n%s", n, raw)
	}
}

func TestEgressRateConnectBurstThenRefuse(t *testing.T) {
	httpAddr, _, echo, _, logPath, _ := rateProxy(t, ratecap.RateCap{RunRPS: 1, RunBurst: 2, MaxWait: 0}, frozen())
	for i := 0; i < 2; i++ {
		if _, _, resp := connect(t, httpAddr, echo); resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT %d: %s, want 200", i, resp.Status)
		}
	}
	_, _, resp := connect(t, httpAddr, echo)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("over-cap CONNECT: %s, want 429", resp.Status)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Error("over-cap CONNECT: no Retry-After header")
	}
	raw, _ := os.ReadFile(logPath)
	if n := strings.Count(string(raw), `"rate_limited"`); n != 1 {
		t.Errorf("%d rate_limited audit lines, want 1:\n%s", n, raw)
	}
}

// An open CONNECT tunnel carries its bytes without a further rate token: the
// egress proxy gates the connection, and the recording proxy gates each request
// inside the tunnel.
func TestEgressRateConnectTunnelCarriesManyRequests(t *testing.T) {
	httpAddr, _, echo, _, _, _ := rateProxy(t, ratecap.RateCap{RunRPS: 1, RunBurst: 1, MaxWait: 0}, frozen())
	c, r, resp := connect(t, httpAddr, echo)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %s", resp.Status)
	}
	for i := 0; i < 5; i++ {
		echoes(t, c, r) // many round-trips, one tunnel, one token
	}
}

func TestEgressRateSocks5Refuse(t *testing.T) {
	_, socksAddr, echo, _, logPath, _ := rateProxy(t, ratecap.RateCap{RunRPS: 1, RunBurst: 1, MaxWait: 0}, frozen())
	if _, code := socksConnect(t, socksAddr, echo); code != 0 {
		t.Fatalf("first SOCKS5: reply %d, want 0", code)
	}
	if _, code := socksConnect(t, socksAddr, echo); code != 1 {
		t.Fatalf("over-cap SOCKS5: reply %d, want 1 (general failure)", code)
	}
	raw, _ := os.ReadFile(logPath)
	if n := strings.Count(string(raw), `"rate_limited"`); n != 1 {
		t.Errorf("%d rate_limited audit lines, want 1:\n%s", n, raw)
	}
}

// The per-host bucket key drops the port, so a scan of many ports of one host
// cannot multiply the rate: a second port of the same host shares the first's
// bucket. (Per-host independence across distinct hosts is covered by the
// limiter's own unit tests.)
func TestEgressRatePortDoesNotMultiplyPlainHTTP(t *testing.T) {
	// Host bucket of one, no run-wide bucket.
	httpAddr, _, _, originA, _, _ := rateProxy(t, ratecap.RateCap{HostRPS: 1, HostBurst: 1, MaxWait: 0}, frozen())

	// A second HTTP origin on another port of 127.0.0.1.
	lnB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lnB.Close() })
	srvB := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })}
	go func() { _ = srvB.Serve(lnB) }()
	t.Cleanup(func() { srvB.Close() })
	originB := lnB.Addr().String()

	if code, _ := plainGET(t, httpAddr, originA); code != http.StatusOK {
		t.Fatalf("port A first: %d, want 200", code)
	}
	// Different port, same host: the bucket is shared, so this is refused.
	if code, _ := plainGET(t, httpAddr, originB); code != http.StatusTooManyRequests {
		t.Fatalf("port B: %d, want 429 (the port must not open a second bucket)", code)
	}
}

// CONNECT keys the bucket by the pinned address, so two ports of one address
// share a bucket as well.
func TestEgressRatePortDoesNotMultiplyConnect(t *testing.T) {
	httpAddr, _, echo, _, _, _ := rateProxy(t, ratecap.RateCap{HostRPS: 1, HostBurst: 1, MaxWait: 0}, frozen())
	// A second TCP target on another port of 127.0.0.1.
	lnB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lnB.Close() })
	go func() {
		for {
			c, err := lnB.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()

	if _, _, resp := connect(t, httpAddr, echo); resp.StatusCode != http.StatusOK {
		t.Fatalf("target A first: %s, want 200", resp.Status)
	}
	// Different port, same 127.0.0.1 address: shared bucket, refused.
	if _, _, resp := connect(t, httpAddr, lnB.Addr().String()); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("target B: %s, want 429 (the port must not open a second bucket)", resp.Status)
	}
}

// With the cap off the proxy is a strict passthrough: many requests all pass and
// nothing is logged as rate_limited.
func TestEgressRateOffIsPassthrough(t *testing.T) {
	httpAddr, _, _, origin, logPath, hits := rateProxy(t, ratecap.RateCap{}, frozen())
	for i := 0; i < 10; i++ {
		if code, _ := plainGET(t, httpAddr, origin); code != http.StatusOK {
			t.Fatalf("request %d: %d, want 200", i, code)
		}
	}
	if got := hits.Load(); got != 10 {
		t.Errorf("origin saw %d of 10 requests", got)
	}
	raw, _ := os.ReadFile(logPath)
	if strings.Contains(string(raw), "rate_limited") {
		t.Errorf("off cap logged a rate_limited decision:\n%s", raw)
	}
}
