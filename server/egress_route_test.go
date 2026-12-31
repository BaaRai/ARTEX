package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/internal/egressroute/routetest"
	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/traffic"
)

const publicIP = "93.184.216.34"

func expectVPN(t *testing.T, vpn *routetest.VPN, want ...string) {
	t.Helper()
	if got := slices.Compact(vpn.Targets()); !slices.Equal(got, want) {
		t.Errorf("the VPN was asked for %q, want %q", got, want)
	}
}

func TestUpdateCheckFollowsServiceSwitch(t *testing.T) {
	local := routetest.LocalDNS(t)
	vpn := routetest.Start(t)
	vpn.Use(true, false)
	if _, err := fetchLatestRelease(context.Background()); err == nil {
		t.Error("got a release without a network")
	}
	if local.Load() == 0 {
		t.Error("switch off: the check did not go out directly")
	}
	expectVPN(t, vpn)
	vpn.Use(false, true)
	before := local.Load()
	if _, err := fetchLatestRelease(context.Background()); err == nil {
		t.Error("got a release from a VPN that refuses")
	}
	expectVPN(t, vpn, "api.github.com:443")
	if local.Load() != before {
		t.Error("switch on: the local DNS was asked")
	}
}

func TestDNSLogUsesVPN(t *testing.T) {
	local := routetest.LocalDNS(t)
	vpn := routetest.Start(t)
	vpn.Host("dnslog.example", publicIP)
	vpn.Host("metadata.example", "169.254.169.254")
	vpn.Use(false, false)
	s := &dnslogService{}
	for _, server := range []string{"https://dnslog.example", "https://metadata.example"} {
		if err := s.request(context.Background(), dnslogConfigValue{Server: server}, "POST", "/register", nil, nil); err == nil {
			t.Errorf("%s: no error", server)
		}
	}
	expectVPN(t, vpn, publicIP+":443")
	if local.Load() != 0 {
		t.Error("the local DNS was asked")
	}
}

func TestModelClientsThroughVPN(t *testing.T) {
	local := routetest.LocalDNS(t)
	vpn := routetest.Start(t)
	vpn.Host("api.llm.example", publicIP)
	vpn.Host("rebound.example", "10.0.0.7")
	s := &Server{}
	own, _ := url.Parse("http://" + publicIP + ":3128")
	guard := newModelURLGuard(s)
	client := &http.Client{Transport: &guardedModelTransport{guard: guard, base: s.modelTransport(guard, own), proxy: "http://proxy.example:3128", checkURL: true}}
	get := func(u string) error {
		resp, err := client.Get(u)
		if err == nil {
			resp.Body.Close()
			t.Errorf("%s: connected", u)
		}
		return err
	}
	vpn.Use(true, false)
	if err := get("https://api.llm.example/v1"); err != nil && strings.Contains(err.Error(), "not allowed") {
		t.Errorf("the guard refused the VPN: %v", err)
	}
	if err := get("https://rebound.example/v1"); err != nil && !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("private answer: %v, want the refusal of the guard", err)
	}
	if triage := s.triageHTTPClient("https://api.llm.example/v1"); triage == nil {
		t.Error("triage: the endpoint was refused")
	} else if _, err := triage.Get("https://api.llm.example/v1"); err == nil {
		t.Error("triage: connected")
	}
	// The name can have another address when the connection is opened.
	direct := &http.Client{Transport: s.modelTransport(guard, own)}
	if _, err := direct.Get("https://rebound.example/v1"); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("private address at the dial: %v, want the refusal of the guard", err)
	}
	expectVPN(t, vpn, publicIP+":443")
	if local.Load() != 0 {
		t.Error("switch on: the local DNS was asked")
	}
	// Off: the lookup of an endpoint stays local.
	vpn.Use(false, true)
	asked := len(vpn.Lookups())
	if _, err := s.lookupModelIPs(context.Background(), "api.llm.example"); err == nil {
		t.Error("resolved without the local DNS")
	}
	if _, err := lookupGateway(context.Background(), "api.llm.example"); err == nil {
		t.Error("gateway resolved without the local DNS")
	}
	if local.Load() == 0 || len(vpn.Lookups()) != asked {
		t.Error("switch off: the VPN was asked for the endpoint")
	}
}

// A model server of the user's own network is always reached directly, and so is
// the proxy in front of it.
func TestProxyOfALocalModelStaysOffTheVPN(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "10.0.0.9:11434")
	const unicode, ascii = "http://b\u00fccher.example:3128", "http://xn--bcher-kva.example:3128"
	for _, tc := range []struct{ proxy, same, dials string }{
		{"http://proxy.example:3128", "http://proxy.example:3128", "proxy.example:3128"},
		{unicode, ascii, "xn--bcher-kva.example:3128"},
		{ascii, unicode, "xn--bcher-kva.example:3128"},
	} {
		t.Run(tc.proxy, func(t *testing.T) {
			name, _, _ := net.SplitHostPort(tc.dials)
			routetest.LocalHost(t, name, publicIP)
			vpn := routetest.Start(t)
			vpn.Use(true, true)
			var dialed []string
			s := &Server{modelDialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				dialed = append(dialed, addr)
				return nil, io.ErrUnexpectedEOF
			}}
			own, _ := url.Parse(tc.proxy)
			guard := newModelURLGuard(s)
			client := &http.Client{Transport: &guardedModelTransport{guard: guard, base: s.modelTransport(guard, own), proxy: tc.proxy, checkURL: true}}
			if _, err := client.Get("http://10.0.0.9:11434/v1"); err == nil {
				t.Error("connected")
			}
			if !slices.Equal(dialed, []string{tc.dials}) {
				t.Errorf("dialled %q, want the proxy", dialed)
			}
			if err := s.checkModelRoute(context.Background(), agent.Config{BaseURL: "http://10.0.0.9:11434/v1", Proxy: tc.proxy}); err != nil {
				t.Errorf("saving: %v", err)
			}
			// An endpoint at the address of the proxy must not take its way around the VPN.
			if _, err := (&http.Client{Transport: s.modelTransport(guard, own)}).Get(tc.same + "/v1"); err == nil || !strings.Contains(err.Error(), "same address") || len(dialed) != 1 {
				t.Errorf("got %v, dialled %q", err, dialed)
			}
			expectVPN(t, vpn)
			if got := vpn.Lookups(); len(got) != 0 {
				t.Errorf("the DNS of the VPN was asked for %q", got)
			}
		})
	}
}

func TestHTTPToolUsesVPN(t *testing.T) {
	local := routetest.LocalDNS(t)
	vpn := routetest.Start(t)
	vpn.Use(false, false)
	m := &Manager{globalProxy: "http://global.example:3128"}
	s := &Server{m: m}
	if got := s.chooseHTTPToolProxy(httpExec{UseRecordingProxy: true}); got.url != "" {
		t.Errorf("proxy = %q, want none in place of the global proxy", got.url)
	}
	res, err := s.runHTTPTool(context.Background(), "t", json.RawMessage(`{"url":"http://own.example/","use_recording_proxy":true,"proxy":"http://proxy.example:3128"}`), nil, nil)
	if err != nil || !res.IsError || strings.Contains(res.Flatten(), "invalid") {
		t.Errorf("a tool with a proxy of its own: got %+v, %v", res, err)
	}
	vpn.Host("proxy.example", publicIP)
	if _, err := newCustomToolProxyGuard(s, false).validateProxyURL(context.Background(), "http://proxy.example:3128"); err != nil {
		t.Errorf("the proxy was not looked up through the VPN: %v", err)
	}
	if _, err := (&http.Client{Transport: routedToolTransport}).Get("http://target.example/"); err == nil {
		t.Error("connected")
	}
	if _, err := m.browserPolicyUpstreamOpen()(context.Background(), "tcp", publicIP+":443"); err == nil {
		t.Error("browser: connected")
	}
	proxy, _ := url.Parse("http://proxy.example:3128")
	if _, err := dialProxy(context.Background(), proxy); err == nil {
		t.Error("proxy check: connected")
	}
	expectVPN(t, vpn, "own.example:80", "target.example:80", publicIP+":443", "proxy.example:3128")
	if local.Load() != 0 {
		t.Error("the local DNS was asked")
	}
}

func TestWebSearchTestUsesTheTargetRoute(t *testing.T) {
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	vpn := routetest.Start(t)
	vpn.Host("api.deepseek.com", publicIP)
	s := &Server{m: &Manager{webSearchBackend: "brave-free", braveKey: "fixture"}}

	// The VPN connects while a test is under way directly.
	prev := net.DefaultResolver
	connect := sync.OnceFunc(func() { vpn.Use(false, false) }) // a late lookup must not repeat it
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		connect()
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	start := time.Now()
	resp := postJSON(t, s.testWebSearch, "/api/settings/web-search/test", map[string]any{})
	net.DefaultResolver = prev // before LocalDNS, which puts back what it finds
	if took := time.Since(start); resp["ok"] != false || took > 4*time.Second {
		t.Errorf("got %v after %s, want the end of the test with the change", resp, took)
	}

	local := routetest.LocalDNS(t)
	guard := newModelURLGuard(s)
	guard.targetRoute = true
	if _, err := guard.validateURL(context.Background(), "https://api.deepseek.com/anthropic", "endpoint"); err != nil {
		t.Error(err)
	}
	if local.Load() != 0 {
		t.Error("the local DNS was asked for the search endpoint")
	}
}

// A call can wait for an approval while the VPN is replaced by a global proxy, and
// follow a redirect after that.
func TestHTTPToolDoesNotGoDirectAfterAChange(t *testing.T) {
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	var direct atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { direct.Add(1) }))
	defer target.Close()
	var redirected atomic.Bool
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Store(true)
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer first.Close()
	for _, url := range []string{target.URL, "http://target.example/"} {
		vpn := routetest.Start(t)
		vpn.Use(false, false)
		vpn.Open("target.example:80", first.Listener.Addr().String())
		m := &Manager{}
		change := sync.OnceFunc(func() {
			m.globalProxy = "http://127.0.0.1:1"
			egressroute.Set(egressroute.Route{})
		})
		ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "7", Enabled: func() bool {
			if url == target.URL || redirected.Load() {
				change()
			}
			return false
		}})
		res, err := (&Server{m: m}).runHTTPTool(ctx, "t", json.RawMessage(`{"url":"`+url+`","use_recording_proxy":true}`), nil, nil)
		if err != nil || !res.IsError || direct.Load() != 0 {
			t.Errorf("%s: %d requests left directly, got %+v, %v", url, direct.Load(), res, err)
		}
	}
	if !redirected.Load() {
		t.Error("no redirect")
	}
}

// Clients that are built once for several connections.
func TestFingerprintFollowsTheProxy(t *testing.T) {
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	vpn := routetest.Start(t)
	vpn.Use(false, false)
	var asked atomic.Value
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Store(r.Method + " " + r.Host)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	m := &Manager{}
	tr := (&Server{m: m}).fingerprintTransport("0", nil)
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "7", Enabled: func() bool { return false }})
	dial := func() {
		t.Helper()
		if c, err := tr.DialContext(ctx, "tcp", publicIP+":443"); err == nil {
			c.Close()
			t.Error("connected")
		}
	}
	dial()
	expectVPN(t, vpn, publicIP+":443")
	m.globalProxy = proxy.URL
	egressroute.Set(egressroute.Route{})
	dial()
	if got := asked.Load(); got != "CONNECT "+publicIP+":443" {
		t.Errorf("the proxy was asked for %v", got)
	}
}

func TestBrowserProxyFollowsTheRouteWithoutCapture(t *testing.T) {
	s := &Server{m: &Manager{}}
	t.Setenv("ARTEX_SANDBOX", "off")
	for _, task := range []string{"", "7"} {
		if bp, err := s.browserProxyForTask(task); bp != nil || err != nil {
			t.Fatalf("without a VPN: task %q got %v, %v", task, bp, err)
		}
	}
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	for _, task := range []string{"", "7"} {
		bp, err := s.browserProxyForTask(task)
		if err != nil || bp == nil {
			t.Fatalf("task %q: got %v, %v", task, bp, err)
		}
		defer bp.Close()
		if task != "" {
			continue // the policy of a task needs its database
		}
		vpn := routetest.Start(t)
		vpn.Use(false, false)
		u, _ := url.Parse(bp.URL())
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}}
		if resp, err := client.Get("http://target.example/"); err == nil {
			resp.Body.Close()
		}
		expectVPN(t, vpn, "target.example:80")
	}
}

func TestBrowserSendsNoUDPAroundTheVPN(t *testing.T) {
	flags := []string{"--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--disable-quic", "--dns-prefetch-disable"}
	has := func(args []string) int {
		n := 0
		for _, f := range flags {
			if slices.Contains(args, f) {
				n++
			}
		}
		return n
	}
	args := func() []string { return sharedBrowserArgs("/tmp/p", "http://127.0.0.1:9", "", "linux", false) }
	before := args()
	if has(before) != 0 {
		t.Errorf("flags without a VPN: %q", before)
	}
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	if after := args(); has(after) != len(flags) || len(after) != len(before)+len(flags) {
		t.Errorf("args = %q", after)
	}
	// The private browser of the Playwright MCP gets them through its config.
	row, cleanup, err := browserMCPRowWithCaptureCAPin(&db.MCPServer{Args: json.RawMessage("[]")})
	if err != nil || cleanup == nil {
		t.Fatalf("no config: %v", err)
	}
	defer cleanup()
	config, err := os.ReadFile(decodeStrMap(row.Env)["PLAYWRIGHT_MCP_CONFIG"])
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range flags {
		if !strings.Contains(string(config), f) {
			t.Errorf("Playwright config lacks %s: %s", f, config)
		}
	}
}

func recordingServer(t *testing.T) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	tr, err := traffic.Open(filepath.Join(t.TempDir(), "traffic"), addr)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = tr.Start(); close(done) }()
	t.Cleanup(func() { _ = tr.Close(); <-done })
	waitTrafficProxy(t, tr)
	return &Server{m: &Manager{traffic: tr, trafficOn: true}}
}

// Capture on, no task and no row of the browser MCP: the browser still gets a
// proxy, which records and uses the VPN.
func TestBrowserStartsWithAProxyWithoutARow(t *testing.T) {
	t.Setenv("ARTEX_SANDBOX", "off")
	s := recordingServer(t)
	if bp, err := s.browserProxyForTask(""); bp != nil || err != nil {
		t.Fatalf("without a VPN: got %v, %v", bp, err)
	}
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	bp, err := s.browserProxyForTask("")
	if err != nil || bp == nil {
		t.Fatalf("got %v, %v, want a proxy", bp, err)
	}
	defer bp.Close()
	if !bp.Recording() {
		t.Error("the proxy does not record")
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "target") }))
	defer target.Close()
	vpn := routetest.Start(t)
	vpn.Open("target.example:80", target.Listener.Addr().String())
	vpn.Use(false, false)
	for _, proxy := range []string{bp.URL(), bp.AuthURL()} {
		u, _ := url.Parse(proxy)
		resp, err := (&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}}).Get("http://target.example/")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != "target" {
			t.Errorf("got %s %q", resp.Status, body)
		}
	}
	expectVPN(t, vpn, "target.example:80")

	if runtime.GOOS == "windows" {
		return // no script can stand for Chromium
	}
	dir := t.TempDir()
	script, argsFile := filepath.Join(dir, "chromium"), filepath.Join(dir, "args")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > '"+argsFile+"'\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.browser = newSharedBrowser(context.Background(), sharedBrowserConfig{Executable: script, ProfileDir: t.TempDir(), TaskProxy: s.browserProxyForTask})
	s.browserStart(httptest.NewRecorder(), httptest.NewRequest("POST", "/", nil))
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--proxy-server=http://127.0.0.1:", "--ignore-certificate-errors-spki-list="} {
		if !strings.Contains(string(args), want) {
			t.Errorf("Chromium was started without %s: %s", want, args)
		}
	}
}

func TestSharedBrowserNeedsAProxyWithTheVPN(t *testing.T) {
	t.Setenv("ARTEX_SANDBOX", "off")
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	none := func(string) (*traffic.BrowserProxy, error) { return nil, nil }
	for name, cfg := range map[string]sharedBrowserConfig{"no factory": {}, "no proxy": {TaskProxy: none}} {
		cfg.Executable, cfg.ProfileDir = filepath.Join(t.TempDir(), "none"), t.TempDir()
		b := newSharedBrowser(context.Background(), cfg)
		for _, row := range []string{"", "http://127.0.0.1:7890"} {
			for _, task := range []string{"", "7"} {
				if err := b.EnsureTask(context.Background(), "s", row, "", "h", task); err != errBrowserNeedsVPNProxy {
					t.Errorf("%s, row proxy %q, task %q: err = %v", name, row, task, err)
				}
			}
		}
		if err := b.Ensure(context.Background(), "s", "", "", "h"); err != errBrowserNeedsVPNProxy {
			t.Errorf("Ensure: err = %v", err)
		}
	}
}

func TestPrivateBrowserNeedsProxyAndFlagsWithTheVPN(t *testing.T) {
	t.Setenv("ARTEX_SANDBOX", "off")
	s := &Server{m: &Manager{}}
	row := &db.MCPServer{Name: browserMCPName, Transport: "stdio", Command: "playwright-mcp", Args: json.RawMessage("[]")}
	none := func(string) (*traffic.BrowserProxy, error) { return nil, nil }
	prepare := func(m *db.MCPServer, factory func(string) (*traffic.BrowserProxy, error)) *db.MCPServer {
		t.Helper()
		dial, cleanup := preparePrivateBrowserMCP(m, "", factory)
		for _, f := range cleanup {
			defer f()
		}
		return dial
	}
	if prepare(row, none) != row || prepare(row, nil) != row {
		t.Error("without a VPN the row changed")
	}
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	if prepare(row, none) != nil || prepare(row, nil) != nil {
		t.Error("the browser starts without a proxy")
	}
	got := prepare(row, s.browserProxyForTask)
	if got == nil {
		t.Fatal("no browser")
	}
	if proxy, _ := browserMCPProxy(jsonStrSlice(got.Args), nil); !strings.HasPrefix(proxy, "http://") {
		t.Errorf("proxy = %q", proxy)
	}
	badCA := *row
	badCA.Env = encodeJSON(map[string]string{"NODE_EXTRA_CA_CERTS": filepath.Join(t.TempDir(), "missing.pem")})
	if prepare(&badCA, s.browserProxyForTask) != nil {
		t.Error("the browser starts without its flags")
	}
}

func TestToolProxyKeepsHTTP2WithoutAToken(t *testing.T) {
	proxy, _ := url.Parse("http://proxy.example:3128")
	s := &Server{m: &Manager{}}
	tr, _ := s.httpProxyTransport(httpToolProxy{url: proxy.String()})
	for name, tr := range map[string]*http.Transport{"tool": tr, "connection test": proxyTestTransport(proxy)} {
		if tr.DialContext != nil {
			t.Errorf("%s: a dialer is set, which turns HTTP/2 off", name)
		}
	}
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	tr, _ = s.httpProxyTransport(httpToolProxy{url: proxy.String()})
	if tr.DialContext == nil || proxyTestTransport(proxy).DialContext == nil {
		t.Error("with a token the dialer is missing")
	}
	// A proxy of the tool on this host would leave around the VPN.
	vpn := routetest.Start(t)
	vpn.Use(false, false)
	reached := false
	local := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer local.Close()
	tr, _ = s.httpProxyTransport(httpToolProxy{url: local.URL, own: local.URL})
	if resp, err := (&http.Client{Transport: tr}).Get("http://target.example/"); err == nil {
		resp.Body.Close()
	}
	if reached {
		t.Error("the proxy on this host was used")
	}
}

// The recorder listens on this host, where the VPN lets nothing else be reached.
func TestWebFetchReachesTheRecorderOnTheVPN(t *testing.T) {
	t.Setenv("ARTEX_SANDBOX", "off")
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	rec := recordingServer(t).m.traffic
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "from the target") }))
	defer target.Close()
	vpn := routetest.Start(t)
	vpn.Open("target.example:80", target.Listener.Addr().String())
	vpn.Use(false, false)
	res, err := agent.NewWebFetchTool(context.Background(), rec.PanelProxyURL(), rec.CACertPath()).
		Call(context.Background(), json.RawMessage(`{"url":"http://target.example/"}`), nil)
	if out, _ := json.Marshal(res); err != nil || !strings.Contains(string(out), "from the target") {
		t.Errorf("got %s, %v", out, err)
	}
	expectVPN(t, vpn, "target.example:80")
}
