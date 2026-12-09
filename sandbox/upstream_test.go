package sandbox

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// echoTarget accepts connections, echoes one line back and counts the accepts.
type echoTarget struct {
	ln net.Listener
	mu sync.Mutex
	n  int
}

func newEchoTarget(t *testing.T) *echoTarget {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &echoTarget{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			e.mu.Lock()
			e.n++
			e.mu.Unlock()
			go func() {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				_, _ = io.WriteString(c, "echo:"+line)
			}()
		}
	}()
	return e
}

func (e *echoTarget) accepts() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.n
}

func (e *echoTarget) port() int { return e.ln.Addr().(*net.TCPAddr).Port }

// fakeSOCKS5 is a no-auth SOCKS5 CONNECT server that records the address asked.
func fakeSOCKS5(t *testing.T) (addr string, asked func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var got []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(br, hdr); err != nil {
					return
				}
				_, _ = io.ReadFull(br, make([]byte, int(hdr[1])))
				_, _ = c.Write([]byte{5, 0})
				req := make([]byte, 4)
				if _, err := io.ReadFull(br, req); err != nil || req[3] != 1 {
					return
				}
				ip := make([]byte, 4)
				_, _ = io.ReadFull(br, ip)
				pb := make([]byte, 2)
				_, _ = io.ReadFull(br, pb)
				target := net.JoinHostPort(net.IP(ip).String(), strconv.Itoa(int(pb[0])<<8|int(pb[1])))
				mu.Lock()
				got = append(got, target)
				mu.Unlock()
				up, err := net.Dial("tcp", target)
				if err != nil {
					_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

// fakeHTTPConnect is an HTTP proxy that answers CONNECT and records the request.
func fakeHTTPConnect(t *testing.T) (addr string, seen func() (target, auth string)) {
	t.Helper()
	var mu sync.Mutex
	var target, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		target, auth = r.Host, r.Header.Get("Proxy-Authorization")
		mu.Unlock()
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, "no", http.StatusBadGateway)
			return
		}
		defer up.Close()
		c, buf, _ := w.(http.Hijacker).Hijack()
		defer c.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		go func() { _, _ = io.Copy(up, buf) }()
		_, _ = io.Copy(c, up)
	}))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String(), func() (string, string) {
		mu.Lock()
		defer mu.Unlock()
		return target, auth
	}
}

func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := ln.Addr().String()
	ln.Close()
	return a
}

func upstreamPolicy(t *testing.T, upstream string) *EgressPolicy {
	t.Helper()
	p, err := NewEgressPolicy("t1", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dial, err := NewUpstreamDialer(upstream)
	if err != nil {
		t.Fatal(err)
	}
	p.Dialer = dial
	return p
}

func roundTrip(t *testing.T, c net.Conn) string {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "hi\n"); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// The target is reached through the upstream, with the address the policy pinned.
func TestUpstreamSOCKS5CarriesPinnedDial(t *testing.T) {
	target := newEchoTarget(t)
	socks, asked := fakeSOCKS5(t)
	p := upstreamPolicy(t, "socks5://"+socks)
	c, _, err := p.DialPinned(context.Background(), "127.0.0.1", target.port(), "test")
	if err != nil {
		t.Fatalf("DialPinned: %v", err)
	}
	defer c.Close()
	if got := roundTrip(t, c); got != "echo:hi\n" {
		t.Fatalf("reply %q", got)
	}
	want := net.JoinHostPort("127.0.0.1", strconv.Itoa(target.port()))
	if a := asked(); len(a) != 1 || a[0] != want {
		t.Fatalf("upstream asked for %v, want [%s]", a, want)
	}
}

func TestUpstreamHTTPConnectCarriesPinnedDialWithAuth(t *testing.T) {
	target := newEchoTarget(t)
	hp, seen := fakeHTTPConnect(t)
	p := upstreamPolicy(t, "http://user:p%40ss@"+hp)
	c, _, err := p.DialPinned(context.Background(), "127.0.0.1", target.port(), "test")
	if err != nil {
		t.Fatalf("DialPinned: %v", err)
	}
	defer c.Close()
	if got := roundTrip(t, c); got != "echo:hi\n" {
		t.Fatalf("reply %q", got)
	}
	tgt, auth := seen()
	if want := net.JoinHostPort("127.0.0.1", strconv.Itoa(target.port())); tgt != want {
		t.Errorf("CONNECT target %q, want %q", tgt, want)
	}
	if want := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:p@ss")); auth != want {
		t.Errorf("Proxy-Authorization %q, want %q", auth, want)
	}
}

// The tunnel is down: nothing reaches the target, and the failure says why.
func TestUpstreamDownNeverFallsBackToDirect(t *testing.T) {
	for _, scheme := range []string{"socks5", "http"} {
		t.Run(scheme, func(t *testing.T) {
			target := newEchoTarget(t)
			p := upstreamPolicy(t, scheme+"://"+closedAddr(t))
			c, _, err := p.DialPinned(context.Background(), "127.0.0.1", target.port(), "test")
			if err == nil {
				c.Close()
				t.Fatal("DialPinned succeeded with the upstream down")
			}
			if !errors.Is(err, ErrUpstreamUnavailable) {
				t.Fatalf("error %v is not ErrUpstreamUnavailable", err)
			}
			time.Sleep(50 * time.Millisecond)
			if n := target.accepts(); n != 0 {
				t.Fatalf("target saw %d direct connection(s) with the upstream down", n)
			}
		})
	}
}

// A target the live upstream cannot reach is the target's failure, not the tunnel's.
func TestUpstreamTargetRefusedIsNotUnavailable(t *testing.T) {
	socks, _ := fakeSOCKS5(t)
	p := upstreamPolicy(t, "socks5://"+socks)
	_, port, _ := net.SplitHostPort(closedAddr(t))
	n, _ := strconv.Atoi(port)
	_, _, err := p.DialPinned(context.Background(), "127.0.0.1", n, "test")
	if err == nil {
		t.Fatal("expected an error")
	}
	if errors.Is(err, ErrUpstreamUnavailable) {
		t.Fatalf("a refused target was reported as an unavailable upstream: %v", err)
	}
}

// The scope check still comes first: an out-of-scope target never reaches the upstream.
func TestUpstreamScopeStillEnforced(t *testing.T) {
	socks, asked := fakeSOCKS5(t)
	p := upstreamPolicy(t, "socks5://"+socks)
	if _, _, err := p.DialPinned(context.Background(), "203.0.113.9", 443, "test"); err == nil {
		t.Fatal("out-of-scope target was dialled")
	}
	if a := asked(); len(a) != 0 {
		t.Fatalf("upstream was asked for %v", a)
	}
}

// Down upstream is a 502 on the HTTP side and general failure on SOCKS5, so the
// worker can tell a dead tunnel from a denial.
func TestUpstreamDownStatusCodes(t *testing.T) {
	p := upstreamPolicy(t, "socks5://"+closedAddr(t))
	ep := NewEgressProxy(p)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodConnect, "http://127.0.0.1:9", nil)
	req.Host = "127.0.0.1:9"
	ep.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "upstream proxy unavailable") {
		t.Errorf("CONNECT: %d %q, want 502 upstream proxy unavailable", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	ep.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9/", nil))
	if rec.Code != http.StatusBadGateway {
		t.Errorf("plain HTTP: %d, want 502", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodConnect, "http://198.51.100.1:443", nil)
	req.Host = "198.51.100.1:443"
	ep.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("denied target: %d, want 403", rec.Code)
	}

	cl, srv := net.Pipe()
	defer cl.Close()
	go ep.handleSOCKS5Conn(context.Background(), srv)
	_, _ = cl.Write([]byte{5, 1, 0})
	_, _ = io.ReadFull(cl, make([]byte, 2))
	_, _ = cl.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 9})
	rep := make([]byte, 10)
	_ = cl.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(cl, rep); err != nil {
		t.Fatal(err)
	}
	if rep[1] != 0x01 {
		t.Errorf("SOCKS5 reply %#x, want 0x01 (general failure)", rep[1])
	}
}

func TestParseUpstreamProxy(t *testing.T) {
	for _, ok := range []string{"socks5://127.0.0.1:1080", "socks5h://u:p@host:1080", "http://proxy:3128"} {
		if _, err := ParseUpstreamProxy(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "host:1080", "https://p:443", "ftp://p:21", "socks5://", "socks5://host", "socks4://h:1"} {
		if _, err := ParseUpstreamProxy(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRedactProxyURLDropsCredentials(t *testing.T) {
	got := RedactProxyURL("socks5://alice:s3cret@10.0.0.1:1080")
	if got != "socks5://10.0.0.1:1080" || strings.Contains(got, "s3cret") || strings.Contains(got, "alice") {
		t.Fatalf("RedactProxyURL = %q", got)
	}
	// An upstream error names the proxy without its credentials.
	_, err := (func() (net.Conn, error) {
		d, _ := NewUpstreamDialer("socks5://alice:s3cret@" + closedAddr(t))
		return d(context.Background(), "tcp", "127.0.0.1:9")
	})()
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("error leaks the password: %v", err)
	}
}

// The runner hands the variable to the proxy container only when it is set.
func TestDockerProxyGetsUpstreamOnlyWhenSet(t *testing.T) {
	ctx := context.Background()
	for _, upstream := range []string{"", "socks5://host.docker.internal:1080"} {
		b, f := newFakeProxyDocker(t)
		b.cfg.EgressUpstream = upstream
		if _, err := b.Exec(ctx, "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeCIDRs: []string{"203.0.113.0/24"}}); err != nil {
			t.Fatalf("upstream %q: Exec: %v", upstream, err)
		}
		if got := f.envValue(EnvEgressUpstream); got != upstream {
			t.Errorf("proxy env %s = %q, want %q", EnvEgressUpstream, got, upstream)
		}
	}
}
