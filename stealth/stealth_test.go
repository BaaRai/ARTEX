package stealth

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestProfilesCoherent(t *testing.T) {
	ps := Profiles()
	if len(ps) < 6 {
		t.Fatalf("got %d profiles, want Chrome/Edge/Firefox/Safari on Windows/macOS", len(ps))
	}
	seen := map[string]bool{}
	for _, p := range ps {
		if seen[p.Name] {
			t.Errorf("duplicate profile %q", p.Name)
		}
		seen[p.Name] = true
		if !IsBrowserUserAgent(p.UserAgent) {
			t.Errorf("%s: User-Agent %q is not browser-like", p.Name, p.UserAgent)
		}
		if p.Header("User-Agent") != p.UserAgent {
			t.Errorf("%s: header User-Agent %q != profile UserAgent %q", p.Name, p.Header("User-Agent"), p.UserAgent)
		}
		if p.TLSClientHello.Client == "" {
			t.Errorf("%s: missing TLS ClientHello", p.Name)
		}
		accept := p.Header("Accept")
		if accept == "" || !strings.Contains(accept, "text/html") {
			t.Errorf("%s: Accept %q", p.Name, accept)
		}
		if p.Header("Accept-Language") == "" || p.Header("Accept-Encoding") == "" {
			t.Errorf("%s: missing Accept-Language/Accept-Encoding", p.Name)
		}
		switch p.Browser {
		case "chrome", "edge":
			if !strings.Contains(p.Header("sec-ch-ua"), p.BrowserVersion()) {
				t.Errorf("%s: sec-ch-ua %q lacks version", p.Name, p.Header("sec-ch-ua"))
			}
			wantPlatform := `"Windows"`
			if p.OS == "macos" {
				wantPlatform = `"macOS"`
			}
			if p.Header("sec-ch-ua-platform") != wantPlatform {
				t.Errorf("%s: platform %q, want %s", p.Name, p.Header("sec-ch-ua-platform"), wantPlatform)
			}
			if p.Header("Sec-Fetch-Mode") != "navigate" || p.Header("Sec-Fetch-Dest") != "document" {
				t.Errorf("%s: missing Sec-Fetch navigation headers", p.Name)
			}
			if strings.Contains(p.UserAgent, "Firefox") || strings.Contains(p.UserAgent, "Safari/605") {
				t.Errorf("%s: incoherent UA %q", p.Name, p.UserAgent)
			}
		case "firefox":
			if p.Header("sec-ch-ua") != "" {
				t.Errorf("%s: Firefox must not send sec-ch-ua", p.Name)
			}
			if !strings.Contains(p.UserAgent, "Firefox/") {
				t.Errorf("%s: UA %q lacks Firefox", p.Name, p.UserAgent)
			}
		case "safari":
			if p.Header("sec-ch-ua") != "" {
				t.Errorf("%s: Safari must not send sec-ch-ua", p.Name)
			}
			if !strings.Contains(p.UserAgent, "Safari/605") {
				t.Errorf("%s: UA %q lacks Safari", p.Name, p.UserAgent)
			}
		default:
			t.Errorf("%s: unknown browser %q", p.Name, p.Browser)
		}
	}
}

// BrowserVersion is a test helper extracting the major version used in UA/sec-ch-ua.
func (p Profile) BrowserVersion() string {
	for _, tok := range []string{"Chrome/", "Edg/", "Firefox/", "Version/"} {
		if i := strings.Index(p.UserAgent, tok); i >= 0 {
			rest := p.UserAgent[i+len(tok):]
			if j := strings.IndexAny(rest, ". "); j >= 0 {
				return rest[:j]
			}
			return rest
		}
	}
	return ""
}

func TestApplyHeadersPreservesExplicit(t *testing.T) {
	p, _ := ProfileByName("chrome-windows")
	h := http.Header{}
	ApplyHeaders(h, p, "GET")
	for _, name := range []string{"User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Sec-Ch-Ua", "Sec-Fetch-Site", "Connection"} {
		if h.Get(name) == "" {
			t.Errorf("missing %s", name)
		}
	}
	if h.Get("User-Agent") != p.UserAgent {
		t.Fatalf("User-Agent = %q", h.Get("User-Agent"))
	}
	// Explicit headers win, including an explicitly empty UA.
	h2 := http.Header{"User-Agent": {""}, "X-Custom": {"v"}}
	ApplyHeaders(h2, p, "GET")
	if got := h2.Get("User-Agent"); got != "" {
		t.Errorf("explicit empty UA overwritten: %q", got)
	}
	if h2.Get("X-Custom") != "v" {
		t.Errorf("X-Custom changed")
	}
	h3 := http.Header{"User-Agent": {"RequiredFixture/2.0"}}
	ApplyHeaders(h3, p, "GET")
	if h3.Get("User-Agent") != "RequiredFixture/2.0" {
		t.Errorf("explicit UA overwritten: %q", h3.Get("User-Agent"))
	}
	// A copied profile value (redirect) is replaced by the newly selected profile.
	other, _ := ProfileByName("firefox-macos")
	h4 := http.Header{}
	ApplyHeaders(h4, p, "GET")
	ApplyHeaders(h4, other, "GET")
	if h4.Get("User-Agent") != other.UserAgent {
		t.Errorf("redirect UA = %q, want %q", h4.Get("User-Agent"), other.UserAgent)
	}
	if h4.Get("Sec-Ch-Ua") != "" {
		t.Errorf("Firefox kept sec-ch-ua: %q", h4.Get("Sec-Ch-Ua"))
	}
}

func TestApplyHeadersNonNavigation(t *testing.T) {
	p, _ := ProfileByName("chrome-windows")
	h := http.Header{}
	ApplyHeaders(h, p, "POST")
	if h.Get("Accept") != "*/*" || h.Get("Sec-Fetch-Mode") != "cors" || h.Get("Sec-Fetch-Dest") != "empty" {
		t.Errorf("non-navigation headers: Accept=%q Mode=%q Dest=%q", h.Get("Accept"), h.Get("Sec-Fetch-Mode"), h.Get("Sec-Fetch-Dest"))
	}
	if h.Get("Sec-Fetch-User") != "" || h.Get("Upgrade-Insecure-Requests") != "" {
		t.Errorf("navigation-only headers on POST: User=%q Upgrade=%q", h.Get("Sec-Fetch-User"), h.Get("Upgrade-Insecure-Requests"))
	}
}

func TestDefaultUserAgentOverride(t *testing.T) {
	t.Setenv(EnvProfile, "")
	t.Setenv(EnvTargetUA, "")
	ua := DefaultUserAgent()
	if !IsBrowserUserAgent(ua) {
		t.Fatalf("default UA %q not browser-like", ua)
	}
	t.Setenv(EnvTargetUA, "Custom/1.0")
	if got := DefaultUserAgent(); got != "Custom/1.0" {
		t.Fatalf("override UA = %q", got)
	}
}

func TestWrapDisabled(t *testing.T) {
	t.Setenv(EnvEnabled, "off")
	base := &http.Transport{}
	if got := WrapTransport(base); got != base {
		t.Fatalf("disabled WrapTransport = %T, want base", got)
	}
}

func TestTransportHTTPHeadersAndReuse(t *testing.T) {
	t.Setenv(EnvEnabled, "")
	t.Setenv(EnvProfile, "")
	t.Setenv(EnvRotate, "")
	var (
		mu     sync.Mutex
		uas    []string
		remote []string
		order  []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		uas = append(uas, r.UserAgent())
		remote = append(remote, r.RemoteAddr)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	tr := NewTransport(Config{TLS: true, HTTP2: true, Decompress: true, HeaderMode: HeaderProfile})
	client := &http.Client{Transport: tr}
	for i := 0; i < 2; i++ {
		resp, err := client.Get(srv.URL + "/x")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	mu.Lock()
	defer mu.Unlock()
	if len(uas) != 2 {
		t.Fatalf("got %d requests", len(uas))
	}
	if !IsBrowserUserAgent(uas[0]) || uas[0] != uas[1] {
		t.Fatalf("UAs = %q", uas)
	}
	if remote[0] != remote[1] {
		t.Fatalf("connection not reused: %q vs %q", remote[0], remote[1])
	}

	// Raw HTTP/1.1 header order: Host, Connection, sec-ch-ua, ..., User-Agent, Accept, ...
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()
	go func() {
		c, err := rawLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
			order = append(order, line)
		}
		_, _ = io.WriteString(c, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
	}()
	p, _ := ProfileByName("chrome-windows")
	req, _ := http.NewRequest("GET", "http://"+rawLn.Addr().String()+"/", nil)
	tr2 := NewTransport(Config{FixedProfile: p.Name, HeaderMode: HeaderProfile})
	resp, err := (&http.Client{Transport: tr2}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(order) < 10 {
		t.Fatalf("raw request too short: %q", order)
	}
	if !strings.HasPrefix(order[0], "GET / HTTP/1.1") || !strings.HasPrefix(order[1], "Host: ") {
		t.Fatalf("raw request start: %q", order[:3])
	}
	joined := strings.Join(order, "")
	ci := strings.Index(joined, "Connection: keep-alive")
	chi := strings.Index(joined, "sec-ch-ua: ")
	uai := strings.Index(joined, "User-Agent: Mozilla/5.0")
	if !(ci >= 0 && chi > ci && uai > chi) {
		t.Fatalf("header order not browser-like:\n%s", joined)
	}
}

func TestTransportHTTPSH2FallbackAndReuse(t *testing.T) {
	t.Setenv(EnvEnabled, "")
	t.Setenv(EnvProfile, "")
	t.Setenv(EnvRotate, "")

	// TLS server with HTTP/2 enabled.
	h2srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Proto", r.Proto)
		w.Header().Set("X-UA", r.UserAgent())
		if r.Header.Get("Connection") != "" {
			t.Errorf("HTTP/2 request carried Connection: %q", r.Header.Get("Connection"))
		}
		if r.Header.Get("Sec-Ch-Ua") == "" || r.Header.Get("Sec-Fetch-Dest") == "" {
			t.Errorf("HTTP/2 request missing browser headers: %v", r.Header)
		}
		_, _ = io.WriteString(w, r.Proto)
	}))
	h2srv.EnableHTTP2 = true
	h2srv.StartTLS()
	defer h2srv.Close()

	tr := NewTransport(Config{
		FixedProfile: "chrome-windows", TLS: true, HTTP2: true, Decompress: true,
		HeaderMode: HeaderProfile, TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	})
	client := &http.Client{Transport: tr}
	resp, err := client.Get(h2srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.ProtoMajor != 2 || string(body) != "HTTP/2.0" {
		t.Fatalf("proto = %s body=%q, want HTTP/2", resp.Proto, body)
	}
	if !IsBrowserUserAgent(resp.Header.Get("X-UA")) {
		t.Fatalf("UA = %q", resp.Header.Get("X-UA"))
	}

	// HTTP/1.1-only TLS server forces the h1 fallback.
	h1srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Proto+" "+r.UserAgent())
	}))
	defer h1srv.Close()
	client1 := &http.Client{Transport: NewTransport(Config{
		FixedProfile: "firefox-windows", TLS: true, HTTP2: true, Decompress: true,
		HeaderMode: HeaderProfile, TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	})}
	resp1, err := client1.Get(h1srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if !strings.HasPrefix(string(b1), "HTTP/1.1 Mozilla/5.0") || !strings.Contains(string(b1), "Firefox/120.0") {
		t.Fatalf("h1 fallback body = %q", b1)
	}
}

func TestTransportHTTPSProxyConnectAndAuth(t *testing.T) {
	t.Setenv(EnvEnabled, "")
	t.Setenv(EnvProfile, "")
	t.Setenv(EnvRotate, "")

	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-UA", r.UserAgent())
		_, _ = io.WriteString(w, r.Proto)
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()
	targetURL, _ := url.Parse(target.URL)
	targetAddr := targetURL.Host

	var (
		connects atomic.Int32
		authSeen atomic.Value
	)
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if strings.HasPrefix(line, "CONNECT ") {
					connects.Add(1)
				}
				var auth string
				for {
					h, err := br.ReadString('\n')
					if err != nil || h == "\r\n" {
						break
					}
					if strings.HasPrefix(strings.ToLower(h), "proxy-authorization:") {
						auth = strings.TrimSpace(strings.SplitN(h, ":", 2)[1])
					}
				}
				authSeen.Store(auth)
				up, err := net.Dial("tcp", targetAddr)
				if err != nil {
					return
				}
				defer up.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	proxyURL, _ := url.Parse("http://user:pass@" + proxyLn.Addr().String())
	tr := NewTransport(Config{
		FixedProfile: "edge-windows", TLS: true, HTTP2: true, Decompress: true,
		HeaderMode: HeaderProfile, TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		Proxy: func(*http.Request) (*url.URL, error) { return proxyURL, nil },
	})
	client := &http.Client{Transport: tr}
	for i := 0; i < 2; i++ {
		resp, err := client.Get(target.URL + "/p")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.ProtoMajor != 2 || string(body) != "HTTP/2.0" {
			t.Fatalf("request %d proto=%s body=%q", i, resp.Proto, body)
		}
		if !strings.Contains(resp.Header.Get("X-UA"), "Edg/133") {
			t.Fatalf("UA = %q", resp.Header.Get("X-UA"))
		}
	}
	if connects.Load() != 1 {
		t.Fatalf("CONNECT count = %d, want 1 (HTTP/2 connection reuse)", connects.Load())
	}
	if got, _ := authSeen.Load().(string); !strings.HasPrefix(got, "Basic ") {
		t.Fatalf("proxy auth = %q", got)
	}
}

func TestTransportHTTPProxyPlain(t *testing.T) {
	var (
		gotURI  atomic.Value
		gotAuth atomic.Value
	)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURI.Store(r.RequestURI)
		gotAuth.Store(r.Header.Get("Proxy-Authorization"))
		w.Header().Set("X-UA", r.UserAgent())
		w.WriteHeader(http.StatusNoContent)
	}))
	defer proxy.Close()
	proxyURL, _ := url.Parse("http://u:p@" + strings.TrimPrefix(proxy.URL, "http://"))
	tr := NewTransport(Config{
		FixedProfile: "chrome-macos", HeaderMode: HeaderProfile,
		Proxy: func(*http.Request) (*url.URL, error) { return proxyURL, nil },
	})
	resp, err := (&http.Client{Transport: tr}).Get("http://example.test/path?q=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got, _ := gotURI.Load().(string); got != "http://example.test/path?q=1" {
		t.Fatalf("proxy saw RequestURI %q", got)
	}
	if got, _ := gotAuth.Load().(string); !strings.HasPrefix(got, "Basic ") {
		t.Fatalf("proxy auth %q", got)
	}
	if !IsBrowserUserAgent(resp.Header.Get("X-UA")) {
		t.Fatalf("UA %q", resp.Header.Get("X-UA"))
	}
}

func TestTransportDecompressGzip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			t.Errorf("Accept-Encoding = %q", r.Header.Get("Accept-Encoding"))
		}
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write([]byte("compressed response"))
	}))
	defer srv.Close()
	tr := NewTransport(Config{FixedProfile: "chrome-windows", HeaderMode: HeaderProfile, Decompress: true})
	resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	// The test server did not actually gzip; gzip.NewReader errors and the
	// transport falls back to the raw body. Use a real gzip response below.
	_ = body
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzipBytes(t, []byte("hello gzip"))
		_, _ = w.Write(gz)
	}))
	defer srv2.Close()
	resp2, err := (&http.Client{Transport: tr}).Get(srv2.URL)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if string(b2) != "hello gzip" || resp2.Header.Get("Content-Encoding") != "" {
		t.Fatalf("decompressed body = %q header=%q", b2, resp2.Header.Get("Content-Encoding"))
	}
}

func gzipBytes(t *testing.T, in []byte) []byte {
	t.Helper()
	var buf strings.Builder
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(in); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return []byte(buf.String())
}

func TestTransportProxyFromEnv(t *testing.T) {
	// Verify ConfigFromHTTPTransport preserves nil Proxy (direct) and explicit
	// proxy functions.
	base := &http.Transport{Proxy: nil}
	cfg := ConfigFromHTTPTransport(base, ConfigFromEnv())
	if cfg.Proxy != nil {
		t.Fatal("nil Proxy on base transport was replaced")
	}
	pu, _ := url.Parse("http://127.0.0.1:9999")
	base2 := &http.Transport{Proxy: http.ProxyURL(pu)}
	cfg2 := ConfigFromHTTPTransport(base2, ConfigFromEnv())
	req, _ := http.NewRequest("GET", "http://example.test/", nil)
	got, err := cfg2.Proxy(req)
	if err != nil || got.String() != pu.String() {
		t.Fatalf("proxy = %v %v", got, err)
	}
}

func TestSessionRotationStable(t *testing.T) {
	cfg := Config{Rotate: "session", Seed: "s"}
	tr := NewTransport(cfg)
	req, _ := http.NewRequest("GET", "https://a.example/", nil)
	ctx := WithSession(context.Background(), "task:1")
	req = req.WithContext(ctx)
	p1 := tr.profileFor(req)
	p2 := tr.profileFor(req)
	if p1.Name != p2.Name {
		t.Fatalf("session profile changed: %q vs %q", p1.Name, p2.Name)
	}
	other, _ := http.NewRequest("GET", "https://b.example/", nil)
	other = other.WithContext(WithSession(context.Background(), "task:2"))
	_ = tr.profileFor(other)
}
