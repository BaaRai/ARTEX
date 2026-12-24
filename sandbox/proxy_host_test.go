package sandbox

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func startEgressProxyForHostTest(t *testing.T, ep *EgressProxy) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- ep.ListenAndServe(ctx, addr, "")
	}()
	t.Cleanup(func() {
		cancel()
		_ = ep.Close()
		<-errCh
	})

	deadline := time.Now().Add(3 * time.Second)
	for {
		c, dialErr := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if dialErr == nil {
			_ = c.Close()
			return addr
		}
		if time.Now().After(deadline) {
			t.Fatalf("egress proxy at %s did not start: %v", addr, dialErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestEgressProxyPlainHTTPPreservesHostOverride(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	logger := NewEgressLogger("host-1", logFile, io.Discard)
	t.Cleanup(func() { logger.Close() })

	pol, err := NewEgressPolicy("host-1", nil, []string{"127.0.0.1/32"}, logger)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var seenHosts []string
	var seenBodies []string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seenHosts = append(seenHosts, r.Host)
		seenBodies = append(seenBodies, string(body))
		mu.Unlock()
		_, _ = fmt.Fprintf(w, "host=%s path=%s", r.Host, r.URL.RequestURI())
	}))
	defer origin.Close()
	originHostPort := strings.TrimPrefix(origin.URL, "http://")

	ep := NewEgressProxy(pol)
	proxyAddr := startEgressProxyForHostTest(t, ep)

	// 1. Exact wire request as sent by curl --proxy http://<proxy> -H "Host: app.example.test" "http://<ip>:<port>/probe?v=1".
	cSingle, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = cSingle.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = fmt.Fprintf(cSingle, "GET http://%s/probe?v=1 HTTP/1.1\r\nHost: app.example.test\r\nConnection: close\r\n\r\n", originHostPort)
	if err != nil {
		cSingle.Close()
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(cSingle), nil)
	if err != nil {
		cSingle.Close()
		t.Fatalf("proxied GET with Host override: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	cSingle.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "host=app.example.test path=/probe?v=1" {
		t.Fatalf("direct proxied response = %d %q, want 200 host=app.example.test path=/probe?v=1", resp.StatusCode, body)
	}

	// 2. Keep-alive connection: GET override -> POST with decoy Host in body -> GET different override -> GET default Host.
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)

	sendAndRead := func(rawReq string) *http.Response {
		t.Helper()
		if _, err := io.WriteString(conn, rawReq); err != nil {
			t.Fatalf("write request: %v", err)
		}
		r, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		return r
	}

	r1 := sendAndRead(fmt.Sprintf("GET http://%s/k1 HTTP/1.1\r\nHost: first.example.test\r\n\r\n", originHostPort))
	b1, _ := io.ReadAll(r1.Body)
	r1.Body.Close()
	if r1.StatusCode != 200 || string(b1) != "host=first.example.test path=/k1" {
		t.Fatalf("keep-alive req 1 = %d %q", r1.StatusCode, b1)
	}

	postBody := "Host: decoy.example.test\r\nhello=world"
	r2 := sendAndRead(fmt.Sprintf(
		"POST http://%s/k2 HTTP/1.1\r\nHost: post.example.test:8443\r\nContent-Length: %d\r\n\r\n%s",
		originHostPort, len(postBody), postBody,
	))
	b2, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	if r2.StatusCode != 200 || string(b2) != "host=post.example.test:8443 path=/k2" {
		t.Fatalf("keep-alive req 2 = %d %q", r2.StatusCode, b2)
	}

	r3 := sendAndRead(fmt.Sprintf("GET http://%s/k3 HTTP/1.1\r\nHost: third.example.test\r\n\r\n", originHostPort))
	b3, _ := io.ReadAll(r3.Body)
	r3.Body.Close()
	if r3.StatusCode != 200 || string(b3) != "host=third.example.test path=/k3" {
		t.Fatalf("keep-alive req 3 = %d %q", r3.StatusCode, b3)
	}

	r4 := sendAndRead(fmt.Sprintf("GET http://%s/k4 HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", originHostPort, originHostPort))
	b4, _ := io.ReadAll(r4.Body)
	r4.Body.Close()
	if r4.StatusCode != 200 || string(b4) != "host="+originHostPort+" path=/k4" {
		t.Fatalf("keep-alive req 4 = %d %q", r4.StatusCode, b4)
	}

	// 3. Chunked POST with Host override.
	cChunk, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cChunk.Close()
	_ = cChunk.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = fmt.Fprintf(cChunk,
		"POST http://%s/chunk HTTP/1.1\r\nHost: chunked.example.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
		originHostPort,
	)
	if err != nil {
		t.Fatal(err)
	}
	rChunk, err := http.ReadResponse(bufio.NewReader(cChunk), nil)
	if err != nil {
		t.Fatal(err)
	}
	bChunk, _ := io.ReadAll(rChunk.Body)
	rChunk.Body.Close()
	if rChunk.StatusCode != 200 || string(bChunk) != "host=chunked.example.test path=/chunk" {
		t.Fatalf("chunked POST = %d %q", rChunk.StatusCode, bChunk)
	}

	// 4. Out-of-scope URL cannot bypass policy using an in-scope Host header.
	cDeny, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cDeny.Close()
	_ = cDeny.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintf(cDeny, "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", originHostPort)
	rDeny, err := http.ReadResponse(bufio.NewReader(cDeny), nil)
	if err != nil {
		t.Fatal(err)
	}
	rDeny.Body.Close()
	if rDeny.StatusCode != http.StatusForbidden {
		t.Fatalf("out-of-scope URL with in-scope Host = %d, want 403", rDeny.StatusCode)
	}

	// 5. Invalid wire Host header is rejected with 400 rather than forwarded or turning into 502.
	cBad, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cBad.Close()
	_ = cBad.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintf(cBad, "GET http://%s/bad HTTP/1.1\r\nHost: bad host\r\nConnection: close\r\n\r\n", originHostPort)
	rBad, err := http.ReadResponse(bufio.NewReader(cBad), nil)
	if err != nil {
		t.Fatal(err)
	}
	rBad.Body.Close()
	if rBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid wire Host status = %d, want 400", rBad.StatusCode)
	}

	// 6. Duplicate Host headers remain rejected with 400 by net/http.
	cDup, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cDup.Close()
	_ = cDup.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintf(cDup, "GET http://%s/dup HTTP/1.1\r\nHost: a.example.test\r\nHost: b.example.test\r\nConnection: close\r\n\r\n", originHostPort)
	rDup, err := http.ReadResponse(bufio.NewReader(cDup), nil)
	if err != nil {
		t.Fatal(err)
	}
	rDup.Body.Close()
	if rDup.StatusCode != http.StatusBadRequest {
		t.Fatalf("duplicate Host status = %d, want 400", rDup.StatusCode)
	}

	// 7. Pipelined POST (with Content-Length) + GET in one write, and 1-byte fragmented reads.
	cPipe, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cPipe.Close()
	_ = cPipe.SetDeadline(time.Now().Add(5 * time.Second))
	pipePayload := fmt.Sprintf(
		"POST http://%s/p1 HTTP/1.1\r\nHost: pipe1.example.test\r\nContent-Length: 5\r\n\r\nhello"+
			"GET http://%s/p2 HTTP/1.1\r\nHost: pipe2.example.test\r\nConnection: close\r\n\r\n",
		originHostPort, originHostPort,
	)
	if _, err := io.WriteString(cPipe, pipePayload); err != nil {
		t.Fatal(err)
	}
	brPipe := bufio.NewReader(cPipe)
	rp1, err := http.ReadResponse(brPipe, nil)
	if err != nil {
		t.Fatal(err)
	}
	bp1, _ := io.ReadAll(rp1.Body)
	rp1.Body.Close()
	if rp1.StatusCode != 200 || string(bp1) != "host=pipe1.example.test path=/p1" {
		t.Fatalf("pipelined req 1 = %d %q", rp1.StatusCode, bp1)
	}
	rp2, err := http.ReadResponse(brPipe, nil)
	if err != nil {
		t.Fatal(err)
	}
	bp2, _ := io.ReadAll(rp2.Body)
	rp2.Body.Close()
	if rp2.StatusCode != 200 || string(bp2) != "host=pipe2.example.test path=/p2" {
		t.Fatalf("pipelined req 2 = %d %q", rp2.StatusCode, bp2)
	}

	cFrag, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cFrag.Close()
	_ = cFrag.SetDeadline(time.Now().Add(5 * time.Second))
	fragReq := fmt.Sprintf("GET http://%s/frag HTTP/1.1\r\nHost: frag.example.test\r\nConnection: close\r\n\r\n", originHostPort)
	for i := 0; i < len(fragReq); i++ {
		if _, err := cFrag.Write([]byte{fragReq[i]}); err != nil {
			t.Fatal(err)
		}
	}
	rFrag, err := http.ReadResponse(bufio.NewReader(cFrag), nil)
	if err != nil {
		t.Fatal(err)
	}
	bFrag, _ := io.ReadAll(rFrag.Body)
	rFrag.Body.Close()
	if rFrag.StatusCode != 200 || string(bFrag) != "host=frag.example.test path=/frag" {
		t.Fatalf("fragmented req = %d %q", rFrag.StatusCode, bFrag)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenBodies) < 3 || seenBodies[2] != postBody {
		t.Fatalf("POST body mismatch: got %q, want %q", seenBodies, postBody)
	}
	if len(seenBodies) < 6 || seenBodies[5] != "hello" {
		t.Fatalf("chunked body mismatch: got %q", seenBodies)
	}
	_ = seenHosts
}

func TestEgressProxyCaptureChainPreservesHostOverride(t *testing.T) {
	pol, logFile := captureTestPolicy(t)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "origin-host=%s", r.Host)
	}))
	defer origin.Close()
	originHostPort := strings.TrimPrefix(origin.URL, "http://")

	direct := NewEgressProxy(pol)
	direct.LogPrefix = "capture-"
	directAddr := startEgressProxyForHostTest(t, direct)
	_, directPortStr, _ := net.SplitHostPort(directAddr)
	directPort, _ := strconv.Atoi(directPortStr)

	rec := &fakeRecorder{t: t, direct: directAddr}
	recLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	recSrv := &http.Server{Handler: rec, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = recSrv.Serve(recLn) }()
	t.Cleanup(func() { _ = recSrv.Close() })

	leg1 := NewEgressProxy(pol)
	leg1.Capture = &CaptureChain{Upstream: recLn.Addr().String(), DirectPort: directPort, Token: testCaptureToken}
	leg1Addr := startEgressProxyForHostTest(t, leg1)

	c, err := net.DialTimeout("tcp", leg1Addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(c, "GET http://%s/vhost HTTP/1.1\r\nHost: app.example.test\r\nConnection: close\r\n\r\n", originHostPort); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("capture-chained GET with Host override: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "origin-host=app.example.test" {
		t.Fatalf("capture-chained response = %d %q, want 200 origin-host=app.example.test", resp.StatusCode, body)
	}

	seen, _ := rec.requests()
	if len(seen) != 1 || seen[0] != "CONNECT "+originHostPort {
		t.Fatalf("recorder saw %q, want CONNECT %s", seen, originHostPort)
	}

	// Policy audit log still records the URL destination IP/port.
	var sawAllow bool
	for _, e := range auditEntries(t, logFile) {
		if e.Decision == "allow" && e.Host == "127.0.0.1" && e.Protocol == "http" {
			sawAllow = true
		}
	}
	if !sawAllow {
		t.Fatalf("audit log missing allow entry for 127.0.0.1 http")
	}

	// Out-of-scope URL with an in-scope Host header is still denied before reaching the recorder.
	cDeny, err := net.DialTimeout("tcp", leg1Addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cDeny.Close()
	_ = cDeny.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(cDeny, "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	rDeny, err := http.ReadResponse(bufio.NewReader(cDeny), nil)
	if err != nil {
		t.Fatal(err)
	}
	rDeny.Body.Close()
	if rDeny.StatusCode != http.StatusForbidden {
		t.Fatalf("capture-chained denied URL status = %d, want 403", rDeny.StatusCode)
	}
	if seenAfter, _ := rec.requests(); len(seenAfter) != 1 {
		t.Fatalf("denied request reached recorder: %q", seenAfter)
	}
}

func TestEgressProxyCaptureChainHostOverrideDownFailsClosed(t *testing.T) {
	pol, logFile := captureTestPolicy(t)

	var hits int
	var mu sync.Mutex
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
	}))
	defer origin.Close()
	originHostPort := strings.TrimPrefix(origin.URL, "http://")

	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	leg1 := NewEgressProxy(pol)
	leg1.Capture = &CaptureChain{Upstream: deadAddr, DirectPort: DefaultCaptureDirectPort, Token: testCaptureToken}
	leg1Addr := startEgressProxyForHostTest(t, leg1)

	c, err := net.DialTimeout("tcp", leg1Addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(c, "GET http://%s/vhost HTTP/1.1\r\nHost: app.example.test\r\nConnection: close\r\n\r\n", originHostPort); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("Host-override request with dead recorder = %d, want 502", resp.StatusCode)
	}
	mu.Lock()
	gotHits := hits
	mu.Unlock()
	if gotHits != 0 {
		t.Fatalf("origin reached %d times while recorder was down", gotHits)
	}
	var sawCaptureErr bool
	for _, e := range auditEntries(t, logFile) {
		if e.Decision == EgressDecisionCaptureError && e.Protocol == "http" {
			sawCaptureErr = true
		}
	}
	if !sawCaptureErr {
		t.Fatalf("audit log missing capture_error for Host-override request when recorder is down")
	}
}
