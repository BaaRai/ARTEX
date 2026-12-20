package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// egressLogLines reads a JSONL audit file into its raw lines.
func egressLogLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

// decodeEgressLine decodes one audit line and blanks its timestamp, after
// checking it is an RFC 3339 time, so the rest compares exactly.
func decodeEgressLine(t *testing.T, line string) EgressLogEntry {
	t.Helper()
	var e EgressLogEntry
	if err := json.Unmarshal([]byte(line), &e); err != nil {
		t.Fatalf("decode %q: %v", line, err)
	}
	if _, err := time.Parse(time.RFC3339Nano, e.TS); err != nil {
		t.Fatalf("ts %q: %v", e.TS, err)
	}
	e.TS = ""
	return e
}

var egressInstanceIDRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// TestEgressLogReasonNeverCIDR: a literal IP denied by the never-list is logged
// once with reason never_cidr, the resolved IP, this proxy's instance id and
// seq 1; the next record from the same logger is seq 2.
func TestEgressLogReasonNeverCIDR(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	logger := NewEgressLogger("t-reason", logFile, io.Discard)
	pol, err := NewEgressPolicy("t-reason", nil, nil, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.Never = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}

	if !egressInstanceIDRe.MatchString(logger.ID()) {
		t.Fatalf("instance id %q, want 16 lowercase hex digits", logger.ID())
	}
	_, err = pol.Check(context.Background(), "127.0.0.1", 3000, "http")
	if !errors.Is(err, errDenyNeverCIDR) {
		t.Fatalf("Check err = %v, want errDenyNeverCIDR", err)
	}
	if want := "egress denied: IP 127.0.0.1 is not in task scope CIDRs" + egressScopeHint; err.Error() != want {
		t.Fatalf("message = %q, want the unchanged %q", err.Error(), want)
	}
	lines := egressLogLines(t, logFile)
	if len(lines) != 1 {
		t.Fatalf("lines = %d, want 1: %q", len(lines), lines)
	}
	want := EgressLogEntry{
		TaskID: "t-reason", Host: "127.0.0.1", Port: 3000, ResolvedIP: "127.0.0.1",
		Protocol: "http", Decision: "deny", Reason: EgressReasonNeverCIDR,
		Proxy: logger.ID(), Seq: 1,
	}
	if got := decodeEgressLine(t, lines[0]); got != want {
		t.Fatalf("record = %+v, want %+v", got, want)
	}
	if !strings.Contains(lines[0], `"reason":"never_cidr"`) || !strings.HasSuffix(lines[0], `"seq":1}`) {
		t.Fatalf("wire form %s lacks reason/seq keys", lines[0])
	}

	if _, err := pol.Check(context.Background(), "127.0.0.2", 3000, "http"); !errors.Is(err, errDenyNeverCIDR) {
		t.Fatalf("second Check err = %v", err)
	}
	lines = egressLogLines(t, logFile)
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2", len(lines))
	}
	want.Host, want.ResolvedIP, want.Seq = "127.0.0.2", "127.0.0.2", 2
	if got := decodeEgressLine(t, lines[1]); got != want {
		t.Fatalf("second record = %+v, want %+v", got, want)
	}
}

// TestEgressLogReasonNotInScopeCIDR is the twin: a literal IP outside the scope
// CIDRs and outside Never is not_in_scope_cidr, not never_cidr.
func TestEgressLogReasonNotInScopeCIDR(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	logger := NewEgressLogger("t-reason", logFile, io.Discard)
	pol, err := NewEgressPolicy("t-reason", nil, []string{"203.0.113.0/24"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.Never = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	if _, err := pol.Check(context.Background(), "198.51.100.7", 443, "https-connect"); !errors.Is(err, errDenyNotInScopeCIDR) {
		t.Fatalf("Check err = %v, want errDenyNotInScopeCIDR", err)
	}
	lines := egressLogLines(t, logFile)
	if len(lines) != 1 {
		t.Fatalf("lines = %d, want 1", len(lines))
	}
	want := EgressLogEntry{
		TaskID: "t-reason", Host: "198.51.100.7", Port: 443, ResolvedIP: "198.51.100.7",
		Protocol: "https-connect", Decision: "deny", Reason: EgressReasonNotInScopeCIDR,
		Proxy: logger.ID(), Seq: 1,
	}
	if got := decodeEgressLine(t, lines[0]); got != want {
		t.Fatalf("record = %+v, want %+v", got, want)
	}
}

// TestEgressLogReasonClasses pins the reason each deny or error site writes.
func TestEgressLogReasonClasses(t *testing.T) {
	refused := errors.New("connection refused")
	cases := []struct {
		name, host, protocol string
		port                 int
		setup                func(p *EgressPolicy)
		dial                 bool
		wantDecision         string
		wantReason           string
		wantIP               string
	}{
		{name: "invalid port", host: "in.example", port: 0, protocol: "http", wantDecision: "deny", wantReason: EgressReasonInvalidPort},
		{name: "domain out of scope", host: "out.example", port: 443, protocol: "http", wantDecision: "deny", wantReason: EgressReasonNotInScopeDomain},
		{name: "deny rule", host: "blocked.in.example", port: 443, protocol: "http", wantDecision: "deny", wantReason: EgressReasonDenyRule,
			setup: func(p *EgressPolicy) {
				if err := p.SetDeny([]DenyRule{{Kind: "exact_domain", Pattern: "blocked.in.example"}}); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "management network", host: "100.64.0.1", port: 443, protocol: "http", wantDecision: "deny", wantReason: EgressReasonManagementNetwork, wantIP: "100.64.0.1"},
		{name: "private answer", host: "private.in.example", port: 443, protocol: "http", wantDecision: "deny", wantReason: EgressReasonPrivateAddress, wantIP: "10.0.0.5"},
		{name: "resolve failed", host: "gone.in.example", port: 443, protocol: "http", wantDecision: EgressDecisionResolveFailed, wantReason: EgressReasonResolveFailed},
		{name: "adb without serial", host: "203.0.113.9", port: 5555, protocol: "socks5", wantDecision: "deny", wantReason: EgressReasonADB, wantIP: "203.0.113.9",
			setup: func(p *EgressPolicy) {
				p.ADBEndpoints = []netip.AddrPort{netip.MustParseAddrPort("203.0.113.9:5555")}
			}},
		{name: "reload failure", host: "in.example", port: 443, protocol: "http", wantDecision: "deny", wantReason: EgressReasonOther,
			setup: func(p *EgressPolicy) {
				p.Reload = func(context.Context) (*EgressPolicy, error) { return nil, errors.New("scope store down") }
			}},
		{name: "upstream refused", host: "in.example", port: 443, protocol: "http", dial: true, wantDecision: EgressDecisionError, wantReason: EgressReasonUpstreamError, wantIP: "203.0.113.10"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logFile := filepath.Join(t.TempDir(), "egress.jsonl")
			logger := NewEgressLogger("t-cls", logFile, io.Discard)
			pol, err := NewEgressPolicy("t-cls", []string{"in.example"}, nil, logger)
			if err != nil {
				t.Fatal(err)
			}
			pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
				switch host {
				case "gone.in.example":
					return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
				case "private.in.example":
					return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
				}
				return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
			}
			var dialed []string
			pol.Dialer = func(_ context.Context, network, addr string) (net.Conn, error) {
				dialed = append(dialed, network+" "+addr)
				return nil, refused
			}
			if tc.setup != nil {
				tc.setup(pol)
			}
			if tc.dial {
				_, _, err = pol.DialPinned(context.Background(), tc.host, tc.port, tc.protocol)
				if !errors.Is(err, ErrEgressUpstream) || !errors.Is(err, refused) {
					t.Fatalf("DialPinned err = %v", err)
				}
				if want := []string{"tcp 203.0.113.10:443"}; len(dialed) != 1 || dialed[0] != want[0] {
					t.Fatalf("dialed %q, want %q", dialed, want)
				}
			} else if _, err = pol.Check(context.Background(), tc.host, tc.port, tc.protocol); err == nil {
				t.Fatal("Check allowed, want a refusal")
			}
			if got := egressReason(err); got != tc.wantReason {
				t.Fatalf("egressReason(%v) = %q, want %q", err, got, tc.wantReason)
			}
			lines := egressLogLines(t, logFile)
			if len(lines) != 1 {
				t.Fatalf("lines = %d, want 1: %q", len(lines), lines)
			}
			want := EgressLogEntry{
				TaskID: "t-cls", Host: tc.host, Port: tc.port, ResolvedIP: tc.wantIP,
				Protocol: tc.protocol, Decision: tc.wantDecision, Reason: tc.wantReason,
				Proxy: logger.ID(), Seq: 1,
			}
			if got := decodeEgressLine(t, lines[0]); got != want {
				t.Fatalf("record = %+v, want %+v", got, want)
			}
		})
	}
}

// recordingDialer connects every dial to target and records what was asked.
type recordingDialer struct {
	mu     sync.Mutex
	target string
	asked  []string
}

func (d *recordingDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.asked = append(d.asked, network+" "+addr)
	d.mu.Unlock()
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", d.target)
}

// TestEgressLogAllowHasNoReason is the allow twin: an in-scope host relayed
// through the proxy is logged as allow, with proxy id and seq, and no reason key.
func TestEgressLogAllowHasNoReason(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "hello")
	}))
	defer upstream.Close()

	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	logger := NewEgressLogger("t-allow", logFile, io.Discard)
	pol, err := NewEgressPolicy("t-allow", []string{"in.example"}, nil, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}
	rd := &recordingDialer{target: upstream.Listener.Addr().String()}
	pol.Dialer = rd.dial

	ep := NewEgressProxy(pol)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = ep.httpServer.Serve(ln) }()
	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	cl := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 10 * time.Second}
	resp, err := cl.Get("http://in.example/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "hello" {
		t.Fatalf("GET = %d %q, want 200 hello", resp.StatusCode, body)
	}
	if want := "tcp 203.0.113.10:80"; len(rd.asked) != 1 || rd.asked[0] != want {
		t.Fatalf("dialer asked %q, want [%q]", rd.asked, want)
	}
	logger.Close()
	lines := egressLogLines(t, logFile)
	if len(lines) != 1 {
		t.Fatalf("lines = %d, want 1: %q", len(lines), lines)
	}
	want := EgressLogEntry{
		TaskID: "t-allow", Host: "in.example", Port: 80, ResolvedIP: "203.0.113.10",
		Protocol: "http", Decision: "allow", Bytes: 5, Proxy: logger.ID(), Seq: 1,
	}
	if got := decodeEgressLine(t, lines[0]); got != want {
		t.Fatalf("record = %+v, want %+v", got, want)
	}
	if strings.Contains(lines[0], `"reason"`) || strings.Contains(lines[0], `"event"`) {
		t.Fatalf("allow record %s carries reason/event keys", lines[0])
	}
}

// policySHA256AExample is sha256 of {"domains":["a.example"],"cidrs":[],"deny":[]}.
const policySHA256AExample = "2a913e9556e39687bc2c5d140f54908764d234533ab69ab74bd642f2ff63d26a"

// TestEgressLifecycleRecords: proxy_start carries counts and the scope
// fingerprint but no allowlist names; it shares the seq sequence with the
// connection records; proxy_stop carries no scope fields.
func TestEgressLifecycleRecords(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	logger := NewEgressLogger("t-life", logFile, io.Discard)
	logger.LogLifecycle(EgressEventProxyStart, "", EgressStartFields([]string{"a.example"}, nil, 3, nil))
	logger.Log(EgressLogEntry{Host: "x.example", Port: 443, Protocol: "http", Decision: "deny", Reason: EgressReasonNotInScopeDomain})
	logger.LogLifecycle(EgressEventProxyStop, EgressStopReasonShutdown, nil)
	logger.Close()

	lines := egressLogLines(t, logFile)
	if len(lines) != 3 {
		t.Fatalf("lines = %d, want 3: %q", len(lines), lines)
	}
	if strings.Contains(lines[0], "a.example") {
		t.Fatalf("proxy_start record names the allowlist: %s", lines[0])
	}
	var start EgressLifecycleRecord
	if err := json.Unmarshal([]byte(lines[0]), &start); err != nil {
		t.Fatal(err)
	}
	if _, err := time.Parse(time.RFC3339Nano, start.TS); err != nil {
		t.Fatalf("ts %q: %v", start.TS, err)
	}
	start.TS = ""
	wantStart := EgressLifecycleRecord{
		TaskID: "t-life", Event: EgressEventProxyStart, Proxy: logger.ID(), Seq: 1,
		EgressLifecycleFields: &EgressLifecycleFields{Domains: 1, CIDRs: 0, Never: 3, Deny: 0, PolicySHA256: policySHA256AExample},
	}
	if start.TaskID != wantStart.TaskID || start.Event != wantStart.Event || start.Proxy != wantStart.Proxy || start.Seq != wantStart.Seq || start.Reason != "" ||
		start.EgressLifecycleFields == nil || *start.EgressLifecycleFields != *wantStart.EgressLifecycleFields {
		t.Fatalf("start = %+v %+v, want %+v %+v", start, start.EgressLifecycleFields, wantStart, wantStart.EgressLifecycleFields)
	}

	if got := decodeEgressLine(t, lines[1]); got.Seq != 2 || got.Proxy != logger.ID() || got.Event != "" {
		t.Fatalf("connection record = %+v, want seq 2, same proxy, no event", got)
	}

	var stop map[string]any
	if err := json.Unmarshal([]byte(lines[2]), &stop); err != nil {
		t.Fatal(err)
	}
	delete(stop, "ts")
	wantStop := map[string]any{"task_id": "t-life", "event": "proxy_stop", "proxy": logger.ID(), "seq": float64(3), "reason": "shutdown"}
	if len(stop) != len(wantStop) {
		t.Fatalf("stop = %v, want %v", stop, wantStop)
	}
	for k, v := range wantStop {
		if stop[k] != v {
			t.Fatalf("stop[%s] = %v, want %v (record %v)", k, stop[k], v, stop)
		}
	}
}

// TestEgressPolicySHA256TracksScope is the twin of the no-names check: the
// fingerprint changes with the domain list, ignores list order, and covers
// cidrs and deny rules.
func TestEgressPolicySHA256TracksScope(t *testing.T) {
	a := EgressPolicySHA256([]string{"a.example"}, nil, nil)
	if a != policySHA256AExample {
		t.Fatalf("sha(a.example) = %s, want %s", a, policySHA256AExample)
	}
	// sha256 of {"domains":["b.example"],"cidrs":[],"deny":[]}.
	if b := EgressPolicySHA256([]string{"b.example"}, nil, nil); b != "33089691b0c66cfa7e3160a91b26874fe15741c1d5e33bb691fc126aa589b6cf" {
		t.Fatalf("sha(b.example) = %s", b)
	}
	if x, y := EgressPolicySHA256([]string{"b.example", "a.example"}, nil, nil), EgressPolicySHA256([]string{"a.example", "b.example"}, nil, nil); x != y {
		t.Fatalf("order changed the fingerprint: %s vs %s", x, y)
	}
	if c := EgressPolicySHA256([]string{"a.example"}, []string{"203.0.113.0/24"}, nil); c == a {
		t.Fatal("cidrs do not change the fingerprint")
	}
	if d := EgressPolicySHA256([]string{"a.example"}, nil, []DenyRule{{Kind: "exact_domain", Pattern: "x.a.example"}}); d == a {
		t.Fatal("deny rules do not change the fingerprint")
	}
}

// TestEgressLoggerInstanceIDsDiffer: each logger (proxy process) gets its own id.
func TestEgressLoggerInstanceIDsDiffer(t *testing.T) {
	var buf bytes.Buffer
	a, b := NewEgressLogger("t", "", &buf), NewEgressLogger("t", "", &buf)
	if !egressInstanceIDRe.MatchString(a.ID()) || !egressInstanceIDRe.MatchString(b.ID()) || a.ID() == b.ID() {
		t.Fatalf("ids %q %q, want two different 16-hex ids", a.ID(), b.ID())
	}
	a.Log(EgressLogEntry{Host: "h", Decision: "deny", Proxy: "forged", Seq: 99})
	got := decodeEgressLine(t, strings.TrimSpace(buf.String()))
	if got.Proxy != a.ID() || got.Seq != 1 {
		t.Fatalf("record proxy=%q seq=%d, want the logger's own %q and 1", got.Proxy, got.Seq, a.ID())
	}
}

// TestEgressLogReasonNAT64Literal pins literalScopeClass on NAT64 literals: the
// IPv4 address a 64:ff9b::/96 literal carries decides its class. Embedding a
// never-list address is never_cidr, embedding a default-denied (private)
// address is private_address, embedding a public address outside the scope is
// not_in_scope_cidr, and the positive twin, inside a scope CIDR, is allowed.
func TestEgressLogReasonNAT64Literal(t *testing.T) {
	cases := []struct {
		name, host string
		cidrs      []string
		wantReason string
	}{
		{name: "embedded never", host: "64:ff9b::7f00:1", wantReason: EgressReasonNeverCIDR},
		{name: "embedded private", host: "64:ff9b::a00:5", wantReason: EgressReasonPrivateAddress},
		{name: "embedded public", host: "64:ff9b::cb00:7107", wantReason: EgressReasonNotInScopeCIDR},
		{name: "embedded public in scope", host: "64:ff9b::cb00:7107", cidrs: []string{"64:ff9b::cb00:7100/120"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logFile := filepath.Join(t.TempDir(), "egress.jsonl")
			logger := NewEgressLogger("t-nat64", logFile, io.Discard)
			defer logger.Close()
			pol, err := NewEgressPolicy("t-nat64", nil, tc.cidrs, logger)
			if err != nil {
				t.Fatal(err)
			}
			pol.Never = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
			addr, err := pol.Check(context.Background(), tc.host, 443, "http")
			if addr.String() != tc.host {
				t.Fatalf("Check addr = %s, want %s", addr, tc.host)
			}
			if tc.wantReason == "" {
				if err != nil {
					t.Fatalf("Check err = %v, want allowed", err)
				}
				if _, statErr := os.Stat(logFile); statErr != nil {
					t.Fatal(statErr)
				}
				if lines := egressLogLines(t, logFile); len(lines) != 0 {
					t.Fatalf("allowed Check logged %q", lines)
				}
				return
			}
			if want := "egress denied: IP " + tc.host + " is not in task scope CIDRs" + egressScopeHint; err == nil || err.Error() != want {
				t.Fatalf("Check err = %v, want %q", err, want)
			}
			if got := egressReason(err); got != tc.wantReason {
				t.Fatalf("egressReason = %q, want %q", got, tc.wantReason)
			}
			lines := egressLogLines(t, logFile)
			if len(lines) != 1 {
				t.Fatalf("lines = %d, want 1: %q", len(lines), lines)
			}
			want := EgressLogEntry{
				TaskID: "t-nat64", Host: tc.host, Port: 443, ResolvedIP: tc.host,
				Protocol: "http", Decision: "deny", Reason: tc.wantReason, Proxy: logger.ID(), Seq: 1,
			}
			if got := decodeEgressLine(t, lines[0]); got != want {
				t.Fatalf("record = %+v, want %+v", got, want)
			}
		})
	}
}
