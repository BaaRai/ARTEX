package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/agentcore"

	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/internal/egressroute/routetest"
	"github.com/Autumn-27/artex/internal/vpnapi"
)

func TestLLMClientsFollowTheSwitch(t *testing.T) {
	routetest.LocalDNS(t)
	vpn := routetest.Start(t)
	client, err := Config{Proxy: "http://127.0.0.1:1"}.quotaAwareHTTPClient("")
	if err != nil {
		t.Fatal(err)
	}
	for name, client := range map[string]*http.Client{"provider": client, "triage": (&SystemOneClient{}).http()} {
		t.Run(name, func(t *testing.T) {
			vpn.Use(false, true)
			asked := len(vpn.Targets())
			if _, err := client.Get("https://api.llm.example/v1"); err == nil {
				t.Error("connected")
			}
			if len(vpn.Targets()) != asked {
				t.Error("the LLM used the VPN although its switch is off")
			}
			vpn.Use(true, false)
			_, err := client.Get("https://api.llm.example/v1")
			if err == nil {
				t.Error("connected")
			} else if strings.Contains(err.Error(), routetest.Token) {
				t.Errorf("the error contains the token: %v", err)
			}
			if got := vpn.Targets()[asked:]; !slices.Equal(got, []string{"api.llm.example:443"}) {
				t.Errorf("the VPN was asked for %q", got)
			}
		})
	}
}

func TestWebSearchFollowsTheRoute(t *testing.T) {
	search := WebSearchOpts{Enabled: true, Backend: "ddgs"}
	var opts agentcore.Options
	search.applyTo(&opts)
	if !opts.EnableWebSearch || len(opts.Tools) != 0 {
		t.Fatalf("without a VPN the options changed: %v, %d tools", opts.EnableWebSearch, len(opts.Tools))
	}

	t.Setenv(vpnapi.EnvToken, routetest.Token)
	local := routetest.LocalDNS(t)
	opts = agentcore.Options{}
	search.applyTo(&opts)
	if opts.EnableWebSearch || len(opts.Tools) != 1 || opts.Tools[0].Name() != "web_search" {
		t.Fatalf("got EnableWebSearch %v and %d tools, want one web_search tool", opts.EnableWebSearch, len(opts.Tools))
	}
	call := func() {
		_, _ = opts.Tools[0].Call(context.Background(), json.RawMessage(`{"query":"x"}`), nil)
	}
	call()
	if local.Load() == 0 {
		t.Error("direct route: the search did not go out directly")
	}
	// The same session, after the change of the route.
	vpn := routetest.Start(t)
	vpn.Use(false, false)
	before := local.Load()
	call()
	if len(vpn.Targets()) == 0 {
		t.Error("route vpn: the search did not use the VPN")
	}
	if local.Load() != before {
		t.Error("route vpn: the local DNS was asked")
	}
}

func TestSandboxDialFallbackUsesVPN(t *testing.T) {
	vpn := routetest.Start(t)
	vpn.Use(false, false)
	dial := RecordingProxyPinnedDialContext("", nil)
	if c, err := dial(context.Background(), "tcp", net.JoinHostPort("192.0.2.7", "80")); err == nil {
		c.Close()
		t.Error("connected")
	}
	if got := vpn.Targets(); !slices.Equal(got, []string{"192.0.2.7:80"}) {
		t.Errorf("the VPN was asked for %q", got)
	}
}

// net/http reads the proxy variables once per process, so the check runs in a new one.
func TestWebFetchIgnoresLoopbackProxiesOnTheVPN(t *testing.T) {
	const child = "ARTEX_TEST_WEBFETCH_CHILD"
	if os.Getenv(child) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestWebFetchIgnoresLoopbackProxiesOnTheVPN$", "-test.v")
		cmd.Env = append(os.Environ(), child+"=1", vpnapi.EnvToken+"="+routetest.Token)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	reached := 0
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached++
		_, _ = w.Write([]byte("from the proxy"))
	}))
	defer proxy.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("from the target")) }))
	defer target.Close()
	t.Setenv("ARTEX_SANDBOX", "off")
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	vpn := routetest.Start(t)
	vpn.Open("target.example:80", target.Listener.Addr().String())
	// One tool reads the environment, the other got a global proxy when it was built.
	for name, configured := range map[string]string{"environment": "", "global proxy": proxy.URL} {
		tool := NewWebFetchTool(context.Background(), configured, "")
		fetch := func() string {
			res, err := tool.Call(context.Background(), json.RawMessage(`{"url":"http://target.example/"}`), nil)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(res)
			return string(b)
		}
		vpn.Use(false, false)
		reached = 0
		if out := fetch(); reached != 0 || !strings.Contains(out, "from the target") {
			t.Errorf("%s, route vpn: %d requests at the proxy, got %s", name, reached, out)
		}
		egressroute.Set(egressroute.Route{})
		if out := fetch(); reached == 0 || !strings.Contains(out, "from the proxy") {
			t.Errorf("%s, direct route: the proxy was not used, got %s", name, out)
		}
	}
}
