package traffic

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/internal/egressroute/routetest"
	"github.com/Autumn-27/artex/internal/vpnapi"
)

// streamTarget serves a response that does not end. ended gets a value when the
// connection of a client is gone.
func streamTarget(t *testing.T) (port string, ended chan struct{}) {
	ended = make(chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream") // the recorder does not wait for its end
		_, _ = io.WriteString(w, "data: start\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		ended <- struct{}{}
	}))
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})
	_, port, _ = net.SplitHostPort(srv.Listener.Addr().String())
	return port, ended
}

func expectEnd(t *testing.T, ended chan struct{}, what string) {
	t.Helper()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Errorf("%s survived", what)
	}
}

func proxied(t *testing.T, proxy string) *http.Client {
	u, err := url.Parse(proxy)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(u)}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 20 * time.Second}
}

func TestCloseUpstreamsCutsDirectConnections(t *testing.T) {
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	routetest.LocalHost(t, "target.example", "127.0.0.1")
	port, ended := streamTarget(t)
	tr, _, _ := startProxy(t)
	recorder := tr.PanelProxyURL()
	browser, err := StartBrowserProxy(BrowserProxyConfig{TaskID: "1", AllowUnauthenticated: true,
		Dial: func(ctx context.Context, network, target string, open DialFunc) (net.Conn, error) {
			return open(ctx, network, target)
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer browser.Close()
	open := func(proxy string) {
		t.Helper()
		resp, err := proxied(t, proxy).Get("http://target.example:" + port + "/")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("got %s: %s", resp.Status, body)
		}
	}
	for name, proxy := range map[string]string{"recorder": recorder, "browser proxy": browser.URL()} {
		open(proxy)
		tr.CloseUpstreams()
		expectEnd(t, ended, "the connection of the "+name)
	}
	// A change of the route does the same without the call.
	open(recorder)
	routetest.Start(t).Use(false, false)
	expectEnd(t, ended, "a direct connection after the change to the VPN")
}

func TestRecorderUsesVPNInsteadOfGlobalProxy(t *testing.T) {
	local := routetest.LocalDNS(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "target") }))
	defer target.Close()
	vpn := routetest.Start(t)
	vpn.Open("target.example:80", target.Listener.Addr().String())
	tr, _, _ := startProxy(t)
	recorder := tr.PanelProxyURL()
	for _, global := range []string{"", "http://global.example:3128", "socks5://global.example:1080"} {
		if err := tr.SetUpstreamProxy(global); err != nil {
			t.Fatal(err)
		}
		vpn.Use(false, false)
		resp, err := proxied(t, recorder).Get("http://target.example/")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != "target" {
			t.Errorf("global proxy %q: got %s %q", global, resp.Status, body)
		}
		if global != "" {
			open, err := ProxyDialer(global)
			if err != nil {
				t.Fatal(err)
			}
			c, err := open(context.Background(), "tcp", "target.example:80")
			if err != nil {
				t.Errorf("ProxyDialer(%q): %v", global, err)
			} else {
				c.Close()
			}
		}
	}
	// No server of the VPN: blocked, not direct.
	egressroute.Set(egressroute.Route{VPN: true})
	resp, err := proxied(t, recorder).Get("http://target.example/")
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("connected without the VPN")
		}
	}
	if got := slices.Compact(vpn.Targets()); !slices.Equal(got, []string{"target.example:80"}) {
		t.Errorf("the VPN was asked for %q", got)
	}
	if n := local.Load(); n != 0 {
		t.Errorf("the local DNS was asked %d times", n)
	}
}

func TestUDPAssociateIsRefusedOnTheVPN(t *testing.T) {
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	addr, err := tr.StartSOCKS5(SOCKS5Config{Addr: "127.0.0.1:0", EnableUDP: true})
	if err != nil {
		t.Fatal(err)
	}
	control, _, rep := socks5UDPAssociate(t, addr, true, socks5AtypIPv4, "0.0.0.0", 0)
	defer control.Close()
	if rep != socks5RepSuccess {
		t.Fatalf("direct route: reply 0x%02x", rep)
	}
	routetest.Start(t).Use(false, false)
	// Well below the idle timeout, which also ends the association.
	_ = control.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(control); err != nil {
		t.Errorf("the association survived the change to the VPN: %v", err)
	}
	refused, _, rep := socks5UDPAssociate(t, addr, true, socks5AtypIPv4, "0.0.0.0", 0)
	defer refused.Close()
	if rep != socks5RepCmdNotSupported {
		t.Errorf("route vpn: reply 0x%02x, want 0x%02x", rep, socks5RepCmdNotSupported)
	}
}
