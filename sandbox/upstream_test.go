package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseEgressUpstream(t *testing.T) {
	if u, err := ParseEgressUpstream(""); err != nil || u != nil {
		t.Fatalf("empty upstream = %v, %v; want nil, nil", u, err)
	}
	cases := []struct {
		raw  string
		addr string
		user string
		pass string
	}{
		{"socks5h://upstream.example:9050", "upstream.example:9050", "", ""},
		{"socks5://upstream.example:9050/", "upstream.example:9050", "", ""},
		{"SOCKS5H://[2001:db8::1]:9050", "[2001:db8::1]:9050", "", ""},
		{"socks5h://user:pass@upstream.example:9050", "upstream.example:9050", "user", "pass"},
	}
	for _, tc := range cases {
		u, err := ParseEgressUpstream(tc.raw)
		if err != nil {
			t.Fatalf("ParseEgressUpstream(%q) error: %v", tc.raw, err)
		}
		if u.Addr != tc.addr || u.Username != tc.user || u.Password != tc.pass {
			t.Fatalf("ParseEgressUpstream(%q) = %+v, want addr=%q user=%q pass=%q", tc.raw, u, tc.addr, tc.user, tc.pass)
		}
		if got, want := u.String(), "socks5h://"+tc.addr; got != want {
			t.Fatalf("String() = %q, want %q", got, want)
		}
		if strings.Contains(u.String(), tc.pass) && tc.pass != "" {
			t.Fatalf("String() leaks the password: %q", u.String())
		}
	}
	bad := []string{
		"http://upstream.example:9050",
		"upstream.example:9050",
		"socks5h://upstream.example",
		"socks5h://:9050",
		"socks5h://upstream.example:99999",
		"socks5h://upstream.example:9050/path",
		"socks5h://upstream.example:9050?x=1",
		"socks5h://upstream.example:9050#frag",
	}
	for _, raw := range bad {
		if u, err := ParseEgressUpstream(raw); err == nil {
			t.Fatalf("ParseEgressUpstream(%q) = %+v, want error", raw, u)
		}
	}
}

func TestParseEgressUpstreamMalformedDoesNotLeakCredentials(t *testing.T) {
	const secret = "s3cr3t-pass"
	// url.Parse itself embeds the raw URL (with the password) in its error.
	for _, raw := range []string{
		"socks5h://user:" + secret + "@upstream.example:notaport",
		"socks5h://user:" + secret + "@[2001:db8::1",
	} {
		_, err := ParseEgressUpstream(raw)
		if err == nil {
			t.Fatalf("ParseEgressUpstream(%q) accepted a malformed URL", raw)
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), raw) {
			t.Fatalf("parse error leaks URL or credentials: %v", err)
		}
		if !strings.Contains(err.Error(), EnvEgressUpstream) {
			t.Fatalf("parse error %q does not name %s", err, EnvEgressUpstream)
		}
	}
}

// fakeSOCKS5 is a minimal RFC 1928 server: it records the CONNECT destination
// and, unless recordOnly or refuseCode is set, relays to the requested target.
type fakeSOCKS5 struct {
	ln          net.Listener
	requireAuth bool
	user, pass  string
	refuseCode  byte
	recordOnly  bool

	mu       sync.Mutex
	accepts  int
	atyp     byte
	target   string
	gotCreds string
}

func startFakeSOCKS5(t *testing.T, f *fakeSOCKS5) *fakeSOCKS5 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fake socks listen: %v", err)
	}
	f.ln = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.accepts++
			f.mu.Unlock()
			go f.serveConn(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeSOCKS5) addr() string { return f.ln.Addr().String() }

func (f *fakeSOCKS5) serveConn(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	ver, err := br.ReadByte()
	if err != nil || ver != 0x05 {
		return
	}
	nMethods, err := br.ReadByte()
	if err != nil {
		return
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	selected := byte(0x00)
	if f.requireAuth {
		selected = 0x02
		offered := false
		for _, m := range methods {
			if m == 0x02 {
				offered = true
			}
		}
		if !offered {
			_, _ = c.Write([]byte{0x05, 0xff})
			return
		}
	}
	if _, err := c.Write([]byte{0x05, selected}); err != nil {
		return
	}
	if selected == 0x02 {
		sub, err := br.ReadByte()
		if err != nil || sub != 0x01 {
			return
		}
		ulen, err := br.ReadByte()
		if err != nil {
			return
		}
		user := make([]byte, ulen)
		if _, err := io.ReadFull(br, user); err != nil {
			return
		}
		plen, err := br.ReadByte()
		if err != nil {
			return
		}
		pass := make([]byte, plen)
		if _, err := io.ReadFull(br, pass); err != nil {
			return
		}
		f.mu.Lock()
		f.gotCreds = string(user) + ":" + string(pass)
		f.mu.Unlock()
		if string(user) != f.user || string(pass) != f.pass {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return
	}
	if hdr[0] != 0x05 || hdr[1] != 0x01 {
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch hdr[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03:
		l, err := br.ReadByte()
		if err != nil {
			return
		}
		b := make([]byte, l)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	default:
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pb))
	target := net.JoinHostPort(host, strconv.Itoa(port))
	f.mu.Lock()
	f.atyp = hdr[3]
	f.target = target
	f.mu.Unlock()
	if f.refuseCode != 0 {
		_, _ = c.Write([]byte{0x05, f.refuseCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if f.recordOnly {
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	tconn, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer tconn.Close()
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	relayBidirectional(c, br, tconn)
}

func (f *fakeSOCKS5) snapshot() (accepts int, atyp byte, target string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.accepts, f.atyp, f.target
}

// startEchoTarget starts a TCP echo server on loopback.
func startEchoTarget(t *testing.T) (int, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return port, port
}

func echoRoundTrip(t *testing.T, conn net.Conn, msg string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, msg); err != nil {
		t.Fatalf("write to proxied conn: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read from proxied conn: %v", err)
	}
	if string(buf) != msg {
		t.Fatalf("echo through upstream = %q, want %q", buf, msg)
	}
	_ = conn.SetDeadline(time.Time{})
}

func TestEgressPolicyDialsThroughUpstream(t *testing.T) {
	targetPort, _ := startEchoTarget(t)
	fake := startFakeSOCKS5(t, &fakeSOCKS5{})

	pol, err := NewEgressPolicy("task-up", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Upstream = &EgressUpstream{Addr: fake.addr(), Timeout: 5 * time.Second}
	// Any use of the direct dialer fails the test: an upstream connection
	// must never be retried directly.
	pol.Dialer = func(context.Context, string, string) (net.Conn, error) {
		t.Error("direct dialer was used although an upstream is configured")
		return nil, errors.New("direct dial forbidden")
	}

	conn, pinned, err := pol.DialPinned(context.Background(), "127.0.0.1", targetPort, "socks5")
	if err != nil {
		t.Fatalf("DialPinned through upstream: %v", err)
	}
	defer conn.Close()
	if pinned.String() != "127.0.0.1" {
		t.Fatalf("pinned = %s, want 127.0.0.1", pinned)
	}
	echoRoundTrip(t, conn, "hello-via-upstream")

	accepts, atyp, target := fake.snapshot()
	if accepts != 1 {
		t.Fatalf("upstream accepts = %d, want 1", accepts)
	}
	if atyp != 0x01 {
		t.Fatalf("CONNECT address type = 0x%02x, want 0x01 (IPv4 literal, never a name)", atyp)
	}
	if target != net.JoinHostPort("127.0.0.1", strconv.Itoa(targetPort)) {
		t.Fatalf("upstream CONNECT target = %q, want pinned target", target)
	}
}

func TestEgressUpstreamSendsPinnedIPv6Literal(t *testing.T) {
	fake := startFakeSOCKS5(t, &fakeSOCKS5{recordOnly: true})
	u := &EgressUpstream{Addr: fake.addr(), Timeout: 5 * time.Second}
	conn, err := u.dialTarget(context.Background(), netip.MustParseAddr("2001:db8::7"), 443)
	if err != nil {
		t.Fatalf("dialTarget v6: %v", err)
	}
	_ = conn.Close()
	_, atyp, target := fake.snapshot()
	if atyp != 0x04 {
		t.Fatalf("CONNECT address type = 0x%02x, want 0x04 (IPv6 literal)", atyp)
	}
	if target != "[2001:db8::7]:443" {
		t.Fatalf("upstream CONNECT target = %q, want [2001:db8::7]:443", target)
	}
}

func TestEgressUpstreamFailClosed(t *testing.T) {
	targetPort, _ := startEchoTarget(t)
	// Reserve a port, then close it: nothing listens on the upstream address.
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.Addr().String()
	_ = dead.Close()

	var logBuf bytes.Buffer
	logger := NewEgressLogger("task-fail", "", &logBuf)
	pol, err := NewEgressPolicy("task-fail", nil, []string{"127.0.0.1/32"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.Upstream = &EgressUpstream{Addr: deadAddr, Timeout: 2 * time.Second}
	directUsed := false
	pol.Dialer = func(context.Context, string, string) (net.Conn, error) {
		directUsed = true
		return nil, errors.New("direct dial forbidden")
	}

	_, _, err = pol.DialPinned(context.Background(), "127.0.0.1", targetPort, "socks5")
	if err == nil {
		t.Fatal("DialPinned succeeded with an unreachable upstream; want ErrEgressUpstream")
	}
	if !errors.Is(err, ErrEgressUpstream) {
		t.Fatalf("DialPinned error = %v, want ErrEgressUpstream", err)
	}
	if directUsed {
		t.Fatal("failed upstream fell back to a direct dial")
	}
	// The failure is audited as an error, with the upstream marked.
	var found bool
	for _, line := range bytes.Split(bytes.TrimSpace(logBuf.Bytes()), []byte{'\n'}) {
		var e EgressLogEntry
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		if e.Decision == EgressDecisionError && e.Protocol == "socks5" {
			found = true
			if !strings.HasPrefix(e.Via, "socks5h://") {
				t.Fatalf("audit entry via = %q, want upstream marker", e.Via)
			}
		}
	}
	if !found {
		t.Fatalf("no error audit entry for failed upstream dial: %s", logBuf.String())
	}
}

func TestEgressUpstreamRefusedConnectIsUpstreamError(t *testing.T) {
	targetPort, _ := startEchoTarget(t)
	fake := startFakeSOCKS5(t, &fakeSOCKS5{refuseCode: 0x02})

	pol, err := NewEgressPolicy("task-refuse", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Upstream = &EgressUpstream{Addr: fake.addr(), Timeout: 5 * time.Second}
	pol.Dialer = func(context.Context, string, string) (net.Conn, error) {
		t.Error("direct dialer used after upstream refused CONNECT")
		return nil, errors.New("direct dial forbidden")
	}

	_, _, err = pol.DialPinned(context.Background(), "127.0.0.1", targetPort, "https-connect")
	if !errors.Is(err, ErrEgressUpstream) {
		t.Fatalf("DialPinned error = %v, want ErrEgressUpstream", err)
	}
	if !strings.Contains(err.Error(), "not allowed by ruleset") {
		t.Fatalf("error %q does not carry the SOCKS5 refusal reason", err)
	}
	if egressErrorStatus(err) != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", egressErrorStatus(err))
	}
	if socksReplyCode(err) != 0x05 {
		t.Fatalf("socks reply = 0x%02x, want 0x05", socksReplyCode(err))
	}
}

func TestEgressPolicyDeniedTargetNeverReachesUpstream(t *testing.T) {
	fake := startFakeSOCKS5(t, &fakeSOCKS5{})
	logger := NewEgressLogger("task-deny", "", io.Discard)
	// No scope CIDR for loopback: the target is denied before any dial.
	pol, err := NewEgressPolicy("task-deny", nil, nil, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.Upstream = &EgressUpstream{Addr: fake.addr(), Timeout: 5 * time.Second}

	_, _, err = pol.DialPinned(context.Background(), "127.0.0.1", 80, "https-connect")
	if err == nil {
		t.Fatal("out-of-scope target was allowed")
	}
	if errors.Is(err, ErrEgressUpstream) {
		t.Fatalf("denial surfaced as upstream error: %v", err)
	}
	accepts, _, _ := fake.snapshot()
	if accepts != 0 {
		t.Fatalf("upstream saw %d connections for a denied target, want 0", accepts)
	}
}

func TestEgressUpstreamUsernamePasswordAuth(t *testing.T) {
	targetPort, _ := startEchoTarget(t)
	fake := startFakeSOCKS5(t, &fakeSOCKS5{requireAuth: true, user: "user", pass: "pass"})

	pol, err := NewEgressPolicy("task-auth", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Upstream = &EgressUpstream{Addr: fake.addr(), Username: "user", Password: "pass", Timeout: 5 * time.Second}
	conn, _, err := pol.DialPinned(context.Background(), "127.0.0.1", targetPort, "socks5")
	if err != nil {
		t.Fatalf("DialPinned with credentials: %v", err)
	}
	echoRoundTrip(t, conn, "authed")
	_ = conn.Close()
	fake.mu.Lock()
	creds := fake.gotCreds
	fake.mu.Unlock()
	if creds != "user:pass" {
		t.Fatalf("upstream got credentials %q, want user:pass", creds)
	}

	// Wrong password: the upstream refuses authentication; fail closed.
	badPol, err := NewEgressPolicy("task-auth-bad", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	badPol.Upstream = &EgressUpstream{Addr: fake.addr(), Username: "user", Password: "wrong", Timeout: 5 * time.Second}
	if _, _, err := badPol.DialPinned(context.Background(), "127.0.0.1", targetPort, "socks5"); !errors.Is(err, ErrEgressUpstream) {
		t.Fatalf("bad credentials error = %v, want ErrEgressUpstream", err)
	}
}

func TestEgressPolicyReloadPreservesUpstream(t *testing.T) {
	pol, err := NewEgressPolicy("task-reload", []string{"a.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	up := &EgressUpstream{Addr: "upstream.example:9050"}
	pol.Upstream = up
	pol.Reload = func(context.Context) (*EgressPolicy, error) {
		return NewEgressPolicy("task-reload", []string{"a.example", "b.example"}, nil, nil)
	}
	cur, err := pol.current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cur.Upstream != up {
		t.Fatalf("reloaded policy dropped the upstream: %+v", cur.Upstream)
	}
}

func TestEgressProxySOCKS5AndConnectThroughUpstream(t *testing.T) {
	targetPort, _ := startEchoTarget(t)
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "http-via-upstream")
	}))
	defer httpSrv.Close()
	tu := strings.TrimPrefix(httpSrv.URL, "http://")
	httpHost, httpPortStr, _ := net.SplitHostPort(tu)
	httpPort, _ := strconv.Atoi(httpPortStr)

	fake := startFakeSOCKS5(t, &fakeSOCKS5{})
	logBuf := &lockedBuffer{}
	logger := NewEgressLogger("task-proxy", "", logBuf)
	defer logger.Close()
	// Loopback target server is on 127.0.0.1; scope CIDR opens it only for this test.
	pol, err := NewEgressPolicy("task-proxy", nil, []string{"127.0.0.1/32"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.Upstream = &EgressUpstream{Addr: fake.addr(), Timeout: 5 * time.Second}
	ep := NewEgressProxy(pol)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1) Task SOCKS5 listener path (ALL_PROXY / nmap wrapper).
	sln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = ep.ServeSOCKS5(ctx, sln) }()
	sconn, err := net.DialTimeout("tcp", sln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = sconn.Write([]byte{0x05, 0x01, 0x00})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(sconn, greet); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		t.Fatalf("socks greeting = %x, %v", greet, err)
	}
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, byte(targetPort >> 8), byte(targetPort)}
	if _, err := sconn.Write(req); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(sconn, rep); err != nil || rep[1] != 0x00 {
		t.Fatalf("socks reply = %x, %v", rep, err)
	}
	echoRoundTrip(t, sconn, "socks-through-tor")
	_ = sconn.Close()

	// 2) HTTP CONNECT path (HTTPS_PROXY).
	hln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		srv := &http.Server{Handler: ep}
		_ = srv.Serve(hln)
	}()
	cconn, err := net.DialTimeout("tcp", hln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(targetPort))
	if _, err := fmt.Fprintf(cconn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatal(err)
	}
	cbr := bufio.NewReader(cconn)
	resp, err := http.ReadResponse(cbr, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT response = %v, %v", resp, err)
	}
	echoRoundTrip(t, &bufferedConn{Conn: cconn, r: cbr}, "connect-through-tor")
	_ = cconn.Close()

	// 3) Plain HTTP path.
	pconn, err := net.DialTimeout("tcp", hln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	pReq := fmt.Sprintf("GET http://%s:%d/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", httpHost, httpPort, httpHost)
	if _, err := io.WriteString(pconn, pReq); err != nil {
		t.Fatal(err)
	}
	pResp, err := http.ReadResponse(bufio.NewReader(pconn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(pResp.Body)
	_ = pResp.Body.Close()
	_ = pconn.Close()
	if pResp.StatusCode != http.StatusOK || string(body) != "http-via-upstream" {
		t.Fatalf("plain HTTP via upstream = %d %q", pResp.StatusCode, body)
	}

	accepts, _, _ := fake.snapshot()
	if accepts != 3 {
		t.Fatalf("upstream accepts = %d, want 3 (socks5, connect, plain http)", accepts)
	}
	// Every allowed exchange carries the upstream marker in the audit log. The
	// SOCKS5 entry is written when the relay ends, just after the client closes.
	countVia := func() int {
		n := 0
		for _, line := range bytes.Split(bytes.TrimSpace([]byte(logBuf.String())), []byte{'\n'}) {
			var e EgressLogEntry
			if json.Unmarshal(line, &e) != nil {
				continue
			}
			if e.Via == "socks5h://"+fake.addr() && e.Decision == "allow" {
				n++
			}
		}
		return n
	}
	deadline := time.Now().Add(3 * time.Second)
	for countVia() < 3 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if viaCount := countVia(); viaCount != 3 {
		t.Fatalf("audit entries with via marker = %d, want 3:\n%s", viaCount, logBuf.String())
	}
}

// lockedBuffer is a goroutine-safe bytes.Buffer for the proxy's concurrent
// audit writes.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The runner hands ARTEX_EGRESS_UPSTREAM to every task egress proxy, and a
// changed value recreates a task's proxy while an unchanged one reuses it.
func TestDockerEgressUpstreamEnvAndProxyRecreate(t *testing.T) {
	f := &captureDocker{}
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })
	ws, au := t.TempDir(), t.TempDir()
	b := NewDockerBackend(DockerConfig{
		SocketPath: sock, WorkspaceRoot: ws, HostWorkspaceRoot: ws,
		AuditRoot: au, HostAuditRoot: au,
		EgressUpstream: "socks5h://upstream.example:9050",
	})
	ctx := context.Background()

	if _, err := b.ensureTaskCapture(ctx, "t-up", nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	proxies, _, _ := f.snapshot()
	if len(proxies) != 1 {
		t.Fatalf("proxies created = %d, want 1", len(proxies))
	}
	if got := envValue(proxies[0], EnvEgressUpstream); got != "socks5h://upstream.example:9050" {
		t.Fatalf("%s = %q, want the configured upstream", EnvEgressUpstream, got)
	}
	if got := envValue(proxies[0], "ARTEX_SCOPE_DOMAINS"); got != "" {
		t.Fatalf("scope domains = %q, want empty", got)
	}

	// Same upstream: the proxy is reused, not recreated.
	if _, err := b.ensureTaskCapture(ctx, "t-up", nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if proxies, _, _ = f.snapshot(); len(proxies) != 1 {
		t.Fatalf("proxy recreated without a config change: %d proxies", len(proxies))
	}

	// Changed upstream: the proxy is replaced with the new value.
	b.cfg.EgressUpstream = "socks5h://upstream.example:9051"
	if _, err := b.ensureTaskCapture(ctx, "t-up", nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	proxies, _, removed := f.snapshot()
	if len(proxies) != 2 || len(removed) == 0 {
		t.Fatalf("proxies = %d, removed = %v; want a replacement", len(proxies), removed)
	}
	if got := envValue(proxies[1], EnvEgressUpstream); got != "socks5h://upstream.example:9051" {
		t.Fatalf("replacement %s = %q, want new upstream", EnvEgressUpstream, got)
	}
}

// Without an upstream the proxy spec is unchanged (no empty env entry).
func TestDockerEgressUpstreamUnsetKeepsEnvUnchanged(t *testing.T) {
	f := &captureDocker{}
	b, _ := newCaptureBackend(t, f, "")
	if _, err := b.ensureTaskCapture(context.Background(), "t-direct", nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	proxies, _, _ := f.snapshot()
	if len(proxies) != 1 || hasEnv(proxies[0], EnvEgressUpstream) {
		t.Fatalf("proxy env = %v, want no %s entry", proxies, EnvEgressUpstream)
	}
}

// TestEgressUpstreamRefusalCodeMapping pins the reply the task proxy sends to
// its own SOCKS5 client when the upstream refuses CONNECT with a specific REP
// code (RFC 1928 §6). The mapping is deliberate: every upstream failure maps
// to 0x05 (connection refused), whatever the upstream REP was. A REP such as
// 0x02 "connection not allowed by ruleset" describes the upstream's rules, not
// the task policy's refusal (which is 0x02 only for the policy's own deny), and
// the HTTP path reports all upstream failures as 502 the same way. See
// socksReplyCode in proxy.go.
func TestEgressUpstreamRefusalCodeMapping(t *testing.T) {
	cases := []struct {
		code byte
		text string
	}{
		{0x01, "general SOCKS server failure"},
		{0x02, "connection not allowed by ruleset"},
		{0x05, "connection refused"},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("0x%02x", tc.code), func(t *testing.T) {
			targetPort, _ := startEchoTarget(t)
			fake := startFakeSOCKS5(t, &fakeSOCKS5{refuseCode: tc.code})
			pol, err := NewEgressPolicy("task-rep", nil, []string{"127.0.0.1/32"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			pol.Upstream = &EgressUpstream{Addr: fake.addr(), Timeout: 5 * time.Second}
			_, _, err = pol.DialPinned(context.Background(), "127.0.0.1", targetPort, "https-connect")
			if !errors.Is(err, ErrEgressUpstream) {
				t.Fatalf("DialPinned error = %v, want ErrEgressUpstream", err)
			}
			if !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("error %q does not name upstream reply 0x%02x (%s)", err, tc.code, tc.text)
			}
			if got := socksReplyCode(err); got != 0x05 {
				t.Fatalf("client SOCKS reply = 0x%02x, want 0x05 for upstream reply 0x%02x", got, tc.code)
			}
			if got := egressErrorStatus(err); got != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502", got)
			}
		})
	}
}

// TestEgressUpstreamHandshakeAbortsOnContextEnd proves a blocked SOCKS5
// handshake (the upstream accepted the TCP connection and never replies) ends
// as soon as the caller's context is canceled or expires, instead of waiting
// for the upstream timeout.
func TestEgressUpstreamHandshakeAbortsOnContextEnd(t *testing.T) {
	for _, tc := range []struct {
		name   string
		newCtx func() (context.Context, context.CancelFunc)
		want   error
	}{
		{"cancel", func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			go func() {
				time.Sleep(100 * time.Millisecond)
				cancel()
			}()
			return ctx, cancel
		}, context.Canceled},
		{"deadline", func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 100*time.Millisecond)
		}, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			accepted := make(chan net.Conn, 1)
			go func() {
				if c, err := ln.Accept(); err == nil {
					accepted <- c
				}
			}()
			t.Cleanup(func() {
				select {
				case c := <-accepted:
					_ = c.Close()
				default:
				}
			})
			// Upstream accepts the connection and never sends a greeting reply,
			// so the handshake blocks in a read; the timeout is far above the
			// context end.
			u := &EgressUpstream{Addr: ln.Addr().String(), Timeout: 30 * time.Second}
			ctx, cancel := tc.newCtx()
			defer cancel()
			start := time.Now()
			conn, err := u.dialTarget(ctx, netip.MustParseAddr("127.0.0.1"), 80)
			if conn != nil {
				_ = conn.Close()
				t.Fatal("dialTarget returned a connection although the context ended")
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			if elapsed := time.Since(start); elapsed > 3*time.Second {
				t.Fatalf("handshake waited %s after context end, want prompt abort", elapsed)
			}
		})
	}
}
