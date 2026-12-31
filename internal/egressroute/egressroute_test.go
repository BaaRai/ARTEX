package egressroute_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	. "github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/internal/egressroute/routetest"
	"github.com/Autumn-27/artex/internal/vpnapi"
)

func testContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func closedAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// checkError fails when err is missing or tells the token or a DNS server.
func checkError(t *testing.T, err error, socks *url.URL) {
	t.Helper()
	if err == nil {
		t.Fatal("no error")
	}
	for _, secret := range []string{routetest.Token, socks.Host, "local DNS"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error %q contains %q", err, secret)
		}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.Server != "" {
		t.Errorf("error names the DNS server %q", dnsErr.Server)
	}
}

func TestLookupNeverFallsBackToLocalDNS(t *testing.T) {
	local := routetest.LocalDNS(t)
	defer Set(Route{})
	for name, r := range map[string]Route{
		"SOCKS closed": {VPN: true, Socks: vpnapi.SocksURL(closedAddr(t), routetest.Token)},
		"no SOCKS":     {VPN: true},
	} {
		t.Run(name, func(t *testing.T) {
			Set(r)
			ips, err := LookupNetIP(testContext(t), "ip", "target.example")
			if err == nil {
				t.Fatalf("resolved to %v", ips)
			}
			if r.Socks != nil {
				checkError(t, err, r.Socks)
			}
			if _, err := DialTarget(&net.Dialer{})(testContext(t), "tcp", "target.example:80"); err == nil {
				t.Error("connected")
			}
		})
	}
	if n := local.Load(); n != 0 {
		t.Errorf("the local DNS was asked %d times", n)
	}
	Set(Route{})
	if _, err := LookupNetIP(testContext(t), "ip", "target.example"); err == nil || local.Load() == 0 {
		t.Errorf("direct route: err %v, %d local questions; want the local DNS", err, local.Load())
	}
}

func TestLookupThroughVPN(t *testing.T) {
	local := routetest.LocalDNS(t)
	vpn := routetest.Start(t)
	vpn.Host("target.example", "192.0.2.7")
	vpn.Use(false, false)
	ips, err := LookupNetIP(testContext(t), "ip", "target.example")
	if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.7" {
		t.Fatalf("got %v, %v", ips, err)
	}
	_, err = LookupNetIP(testContext(t), "ip", "missing.example")
	checkError(t, err, vpn.Socks)
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
		t.Errorf("err = %#v, want not found", err)
	}
	for _, q := range vpn.Lookups() {
		if q != "target.example." && q != "missing.example." {
			t.Errorf("asked for %q: a search domain was added", q)
		}
	}
	if ips, err = LookupNetIP(testContext(t), "ip", "192.0.2.9"); err != nil || len(ips) != 1 {
		t.Errorf("literal: %v, %v", ips, err)
	}
	if local.Load() != 0 {
		t.Error("the local DNS was asked")
	}
}

func TestLLMProxySwitch(t *testing.T) {
	socks := vpnapi.SocksURL("artex-vpn:1080", routetest.Token)
	ownURL := &url.URL{Scheme: "http", Host: "proxy.example:3128"}
	own := http.ProxyURL(ownURL)
	t.Setenv(LLMPrivateEndpointsEnv, "models.corp.example:8000")
	defer Set(Route{})
	const public = "https://api.llm.example/v1"
	on := Route{VPN: true, Socks: socks, LLM: true}
	for _, tc := range []struct {
		name, endpoint string
		route          Route
		own            func(*http.Request) (*url.URL, error)
		want           *url.URL
	}{
		{"off", public, Route{VPN: true, Socks: socks, Services: true}, nil, nil},
		{"off with own proxy", public, Route{VPN: true, Socks: socks}, own, ownURL},
		{"no VPN", public, Route{Socks: socks, LLM: true}, own, ownURL},
		{"on", public, on, nil, socks},
		{"on with own proxy", public, on, own, socks},
		{"loopback", "http://127.0.0.1:11434", on, nil, nil},
		{"loopback with own proxy", "http://[::1]:11434", on, own, ownURL},
		{"private address", "http://192.168.1.5:8000", on, nil, nil},
		{"container name", "http://ollama:11434", on, nil, nil},
		{"Docker host", "http://host.docker.internal:11434", on, nil, nil},
		{"listed endpoint", "http://Models.corp.example.:8000", on, nil, nil},
		{"public address", "http://203.0.113.4:8000", on, nil, socks},
	} {
		t.Run(tc.name, func(t *testing.T) {
			Set(tc.route)
			got, err := LLMProxy(tc.own)(httptest.NewRequest("POST", tc.endpoint, nil))
			if err != nil {
				t.Fatal(err)
			}
			if (got == nil) != (tc.want == nil) || got != nil && got.String() != tc.want.String() {
				t.Errorf("proxy = %v, want %v", got, tc.want)
			}
		})
	}
	Set(Route{VPN: true, LLM: true})
	if _, err := LLMProxy(own)(httptest.NewRequest("POST", public, nil)); err == nil {
		t.Error("no error without a SOCKS server")
	}
}

func TestServiceProxySwitch(t *testing.T) {
	socks := vpnapi.SocksURL("artex-vpn:1080", routetest.Token)
	defer Set(Route{})
	r := httptest.NewRequest("GET", "https://api.github.com/", nil)
	for _, tc := range []struct {
		route            Route
		service, targets bool
	}{
		{Route{}, false, false},
		{Route{Socks: socks, Services: true}, false, false},
		{Route{VPN: true, Socks: socks, LLM: true}, false, true},
		{Route{VPN: true, Socks: socks, Services: true}, true, true},
	} {
		Set(tc.route)
		if got, err := ServiceProxy(r); err != nil || (got != nil) != tc.service {
			t.Errorf("%+v: ServiceProxy = %v, %v", tc.route, got, err)
		}
		if got, err := TargetProxy(r); err != nil || (got != nil) != tc.targets {
			t.Errorf("%+v: TargetProxy = %v, %v", tc.route, got, err)
		}
	}
	Set(Route{VPN: true, Services: true})
	if _, err := ServiceProxy(r); err == nil {
		t.Error("ServiceProxy: no error without a SOCKS server")
	}
	if _, err := TargetProxy(r); err == nil {
		t.Error("TargetProxy: no error without a SOCKS server")
	}
}

func TestIsSocksAddr(t *testing.T) {
	defer Set(Route{})
	Set(Route{VPN: true, Socks: vpnapi.SocksURL("127.0.0.1:1080", routetest.Token)})
	for addr, want := range map[string]bool{
		"127.0.0.1:1080": true,
		"127.0.0.1:1081": false,
		"127.0.0.2:1080": false,
		"[::1]:1080":     false,
		"artex-vpn:1080": false,
		"127.0.0.1":      false,
		"":               false,
	} {
		if got := IsSocksAddr(addr); got != want {
			t.Errorf("IsSocksAddr(%q) = %v", addr, got)
		}
	}
	// A guard sees the address behind the name.
	Set(Route{VPN: true, Socks: vpnapi.SocksURL("localhost:1080", routetest.Token)})
	if !IsSocksAddr("127.0.0.1:1080") || IsSocksAddr("127.0.0.1:1081") || IsSocksAddr("10.0.0.1:1080") {
		t.Error("wrong answer for the address of a named server")
	}
	Set(Route{Socks: vpnapi.SocksURL("127.0.0.1:1080", routetest.Token)})
	if IsSocksAddr("127.0.0.1:1080") {
		t.Error("accepted on the direct route")
	}
}

// echo serves connections that send back what they get.
func echo(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return l.Addr().String()
}

func TestDialTargetThroughVPN(t *testing.T) {
	local := routetest.LocalDNS(t)
	vpn := routetest.Start(t)
	vpn.Open("target.example:80", echo(t))
	vpn.Use(false, false)
	dial := DialTarget(&net.Dialer{})
	c, err := dial(testContext(t), "tcp", "target.example:80")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// The half-close has to reach the target, which then ends its own side.
	if _, err := io.WriteString(c, "hello"); err != nil {
		t.Fatal(err)
	}
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(c); err != nil || string(got) != "hello" {
		t.Errorf("got %q, %v", got, err)
	}
	_, err = dial(testContext(t), "tcp", "closed.example:80")
	checkError(t, err, vpn.Socks)
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("err = %v, want connection refused", err)
	}
	if _, err = dial(testContext(t), "udp", "target.example:80"); err == nil {
		t.Error("UDP was dialled")
	}
	if local.Load() != 0 {
		t.Error("the local DNS was asked")
	}
}

// A program on this host may forward to the internet, so only the listeners of
// the panel itself are reached there.
func TestThisHostIsRefusedOnTheVPN(t *testing.T) {
	vpn := routetest.Start(t)
	addr := echo(t)
	_, port, _ := net.SplitHostPort(addr)
	dials := map[string]DialFunc{"target": DialTarget(&net.Dialer{}), "service": DialService(&net.Dialer{})}
	try := func(name, addr string, want bool) {
		t.Helper()
		c, err := dials[name](testContext(t), "tcp", addr)
		if err == nil {
			c.Close()
		}
		if (err == nil) != want {
			t.Errorf("%s %s: err = %v, want a connection: %v", name, addr, err, want)
		}
	}
	try("target", addr, true)
	vpn.Use(false, true)
	for name := range dials {
		try(name, addr, false)
		try(name, "localhost:"+port, false)
		try(name, "0.0.0.0:"+port, false)
	}
	vpn.Use(false, false)
	try("service", addr, true)
	for _, listen := range []string{addr, ":" + port, "0.0.0.0:" + port} {
		forget := RegisterListener(listen)
		try("target", addr, true)
		forget()
		try("target", addr, false)
	}
	if got := vpn.Targets(); len(got) != 0 {
		t.Errorf("the VPN was asked for %q", got)
	}
}

func TestDialChecksTheAddressItConnectsTo(t *testing.T) {
	vpn := routetest.Start(t)
	vpn.Host("good.example", "192.0.2.7")
	vpn.Host("bad.example", "10.0.0.7")
	vpn.Open("192.0.2.7:443", echo(t))
	vpn.Use(false, true)
	refused := errors.New("private address")
	dial := DialService(&net.Dialer{Control: func(_, addr string, _ syscall.RawConn) error {
		if strings.HasPrefix(addr, "10.") {
			return refused
		}
		return nil
	}})
	c, err := dial(testContext(t), "tcp", "good.example:443")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if _, err := dial(testContext(t), "tcp", "bad.example:443"); !errors.Is(err, refused) {
		t.Errorf("err = %v", err)
	}
	if got := vpn.Targets(); len(got) != 1 || got[0] != "192.0.2.7:443" {
		t.Errorf("the VPN was asked for %q, want the checked address only", got)
	}
}

func isClosed(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, err := c.Read(make([]byte, 1))
	return !errors.Is(err, os.ErrDeadlineExceeded)
}

func TestSetClosesConnectionsOfTheOldRoute(t *testing.T) {
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	vpn := routetest.Start(t)
	Set(Route{})
	ln := echo(t)
	// 127.0.0.1 is this host, which every route reaches directly.
	_, port, _ := net.SplitHostPort(ln)
	open := func(dial DialFunc) net.Conn {
		c, err := dial(testContext(t), "tcp", "service.example:"+port)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	routetest.LocalHost(t, "service.example", "127.0.0.1")
	d := &net.Dialer{}
	target, service := open(DialTarget(d)), open(DialService(d))
	// A proxy on this host takes a connection further on the old route.
	proxied, err := DialTarget(d)(testContext(t), "tcp", ln)
	if err != nil {
		t.Fatal(err)
	}
	defer proxied.Close()
	llm := open(TrackLLM(d.DialContext))
	vpn.Use(false, false)
	if !isClosed(target) {
		t.Error("a direct connection to a target survived the change to the VPN")
	}
	if !isClosed(proxied) {
		t.Error("a connection to a proxy on this host survived the change to the VPN")
	}
	if isClosed(service) || isClosed(llm) {
		t.Error("a connection of a kind that stays direct was closed")
	}
	vpn.Use(true, true)
	if !isClosed(service) || !isClosed(llm) {
		t.Error("a direct connection survived its switch")
	}
}

func TestDialThatStraddlesAChangeFails(t *testing.T) {
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	vpn := routetest.Start(t)
	vpn.Use(false, false)
	Set(Route{})
	addr := echo(t)
	slow := func(ctx context.Context, network, _ string) (net.Conn, error) {
		vpn.Use(true, true)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	if _, err := TrackLLM(slow)(testContext(t), "tcp", "api.llm.example:443"); err == nil {
		t.Error("a connection opened on the old route was returned")
	}
	Set(Route{})
	ctx := WithRoute(testContext(t))
	vpn.Use(true, true)
	dialed := false
	fast := TrackLLM(func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = true
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	})
	if _, err := fast(ctx, "tcp", addr); err == nil {
		t.Error("a request that chose its proxy on the old route got a connection")
	}
	if dialed {
		t.Error("it was dialled, which asks the local DNS for the name")
	}
}

// A call that chose its proxy for one route must not go on without it on the next.
func TestPinnedCallEndsWithItsRoute(t *testing.T) {
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	vpn := routetest.Start(t)
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	dial := DialTarget(&net.Dialer{})
	vpn.Use(false, false)
	ctx, done := Pin(testContext(t))
	defer done()
	vpn.Use(true, true) // the way of targets stays
	if ctx.Err() != nil {
		t.Error("the call ended although its route stayed")
	}
	Set(Route{})
	if ctx.Err() == nil || !strings.Contains(context.Cause(ctx).Error(), "route changed") {
		t.Errorf("after the change: %v", context.Cause(ctx))
	}
	// net/http dials with the values of a context, not with its end.
	if c, err := dial(context.WithoutCancel(ctx), "tcp", addr); err == nil || !strings.Contains(err.Error(), "route changed") {
		t.Errorf("got %v, %v", c, err)
	}
	if c, err := dial(WithRoute(context.WithoutCancel(ctx)), "tcp", addr); err == nil {
		c.Close()
		t.Error("tied again to the new route")
	}
	ctx, done = Pin(testContext(t))
	c, err := dial(ctx, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	done()
	if ctx.Err() == nil {
		t.Error("done did not end the context")
	}
}

// net/http uses an open HTTP/2 connection for a host whatever proxy the request
// has now.
func TestHTTP2ConnectionDoesNotSurviveTheSwitch(t *testing.T) {
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	vpn := routetest.Start(t)
	Set(Route{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	vpn.Open("example.com:443", addr)
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = LLMProxy(nil)
	tr.DialContext = TrackLLM(func(ctx context.Context, network, to string) (net.Conn, error) {
		if to == "example.com:443" {
			to = addr
		}
		return (&net.Dialer{}).DialContext(ctx, network, to)
	})
	defer tr.CloseIdleConnections()
	get := func() {
		req, _ := http.NewRequestWithContext(WithRoute(testContext(t)), "GET", "https://example.com/", nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.ProtoMajor != 2 {
			t.Fatalf("got %s", resp.Proto)
		}
	}
	get()
	vpn.Use(true, false)
	get()
	if got := vpn.Targets(); len(got) != 1 {
		t.Errorf("the VPN was asked for %q after the switch, want the endpoint", got)
	}
}

// Set may run after the transport has chosen a proxy and before it dials.
func TestLLMTransportDialsOnTheRouteOfItsProxy(t *testing.T) {
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	vpn := routetest.Start(t)
	reached := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer srv.Close()
	tr := &http.Transport{
		DialContext: TrackLLM(func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		}),
		Proxy: func(r *http.Request) (*url.URL, error) {
			u, err := LLMProxy(nil)(r)
			vpn.Use(true, true)
			return u, err
		},
	}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: LLMTransport(tr)}).Get("http://api.llm.example/")
	if err == nil {
		resp.Body.Close()
	}
	if reached {
		t.Error("the request left directly after the change to the VPN")
	}
}
