package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/norma/agentcore"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/internal/egressroute/routetest"
	"github.com/Autumn-27/artex/internal/vpnapi"
)

// The tools of a run exist before a change of the route or of the proxy, and are
// called after it.
func TestRunningToolsFollowTheProxy(t *testing.T) {
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"} {
		t.Setenv(name, "")
	}
	local := routetest.LocalDNS(t)
	vpn := routetest.Start(t)
	var atX, atY atomic.Int32
	count := func(n *atomic.Int32) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			n.Add(1)
			w.WriteHeader(http.StatusBadGateway)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	x, y := count(&atX), count(&atY)

	var now atomic.Value
	proxyNow := func() string { return now.Load().(string) }
	FollowGlobalProxy(proxyNow)
	t.Cleanup(func() { FollowGlobalProxy(nil) })
	// In the order of the VPN controller: never direct in between.
	change := func(to string) {
		if to == "vpn" {
			vpn.Use(false, false)
			now.Store("")
			return
		}
		now.Store(to)
		egressroute.Set(egressroute.Route{})
	}

	cve := 1000
	inputs := map[string]func() string{
		"WebFetch":   func() string { return `{"url":"http://target.example/"}` },
		"web_search": func() string { return `{"query":"x"}` },
		"cve_lookup": func() string { cve++; return fmt.Sprintf(`{"cve_id":"CVE-2024-%d"}`, cve) }, // answers are cached
	}
	for _, start := range []string{"vpn", x} {
		change(start)
		ts := &ToolSet{}
		ts.SetProxy(proxyNow(), "")
		var opts agentcore.Options
		WebSearchOpts{Enabled: true, Backend: "ddgs", Proxy: proxyNow(), ProxyNow: proxyNow}.applyTo(&opts)
		tools := []actool.CoreTool{NewWebFetchTool(context.Background(), proxyNow(), ""), opts.Tools[0], ts.cveLookup()}
		for _, to := range []string{"vpn", x, y, "vpn", y, x, ""} {
			change(to)
			for _, tool := range tools {
				vpns, xs, ys, directs := len(vpn.Targets()), atX.Load(), atY.Load(), local.Load()
				if _, err := tool.Call(context.Background(), json.RawMessage(inputs[tool.Name()]()), nil); err != nil {
					t.Fatal(err)
				}
				got := []bool{len(vpn.Targets()) > vpns, atX.Load() > xs, atY.Load() > ys, local.Load() > directs}
				if want := []bool{to == "vpn", to == x, to == y, to == ""}; !slices.Equal(got, want) {
					t.Errorf("%s built on %q, now on %q: VPN, X, Y, direct = %v", tool.Name(), start, to, got)
				}
			}
		}
	}
}

type envTool struct {
	actool.CoreTool
	env []string
}

func (e *envTool) Name() string { return "env" }

func (e *envTool) Call(_ context.Context, _ json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	e.env = tc.Env
	return actool.Text(""), nil
}

// Commands on this host get the proxy by their environment.
func TestRunningCommandsFollowTheProxy(t *testing.T) {
	const x, y = "http://x.example:1", "socks5://y.example:2"
	now := ""
	FollowGlobalProxy(func() string { return now })
	t.Cleanup(func() { FollowGlobalProxy(nil) })
	call := func(env []string) []string {
		tool := &envTool{}
		before := slices.Clone(env)
		if _, err := guardPanic(tool).Call(context.Background(), nil, &actool.ToolContext{Env: env}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(env, before) {
			t.Error("the environment of the run changed")
		}
		return tool.env
	}
	task := []string{"ARTEX_TASK=7"}
	with := func(proxy string) []string { return append(proxyEnv(proxy, ""), task...) }
	now = x
	if got := call(task); !slices.Equal(got, task) {
		t.Errorf("without a token: %q", got)
	}
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	for name, c := range map[string]struct {
		env  []string
		now  string
		want string
	}{
		"none to X":        {task, x, x},
		"X to Y":           {with(x), y, y},
		"X stays":          {with(x), x, x},
		"X to nothing":     {with(x), "", x}, // it could show the real IP
		"recorder follows": {append(proxyEnv("http://recorder", "/ca.pem"), task...), x, "recorder"},
	} {
		now = c.now
		got := call(c.env)
		if !slices.Contains(got, task[0]) {
			t.Errorf("%s: other variables are gone: %q", name, got)
		}
		seen := 0
		for _, kv := range got {
			if k, v, _ := strings.Cut(kv, "="); isBashProxyEnvVar(k) {
				if seen++; !strings.Contains(v, c.want) {
					t.Errorf("%s: %s", name, kv)
				}
			}
		}
		if seen != 6 {
			t.Errorf("%s: %d proxy variables", name, seen)
		}
	}
}
