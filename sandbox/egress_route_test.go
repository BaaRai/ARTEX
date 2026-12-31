package sandbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Autumn-27/artex/internal/vpnapi"
)

// routeDocker is a Docker API that keeps the containers it is asked for.
type routeDocker struct {
	mu         sync.Mutex
	seq        int
	containers map[string]*routeContainer // by name
	failDelete map[string]bool            // names whose removal answers 500
	execs      []string                   // bodies of the exec requests
	onStart    func(name string)          // called without the lock
}

type routeContainer struct {
	id, body string
	running  bool
}

func (c *routeContainer) env() []string {
	var spec struct{ Env []string }
	_ = json.Unmarshal([]byte(c.body), &spec)
	return spec.Env
}

func (c *routeContainer) envValue(key string) string {
	for _, kv := range c.env() {
		if v, ok := strings.CutPrefix(kv, key+"="); ok {
			return v
		}
	}
	return ""
}

func newRouteDocker(t *testing.T, cfg DockerConfig) (*DockerBackend, *routeDocker) {
	t.Helper()
	root := t.TempDir()
	cfg.WorkspaceRoot, cfg.AuditRoot = root, root
	f := &routeDocker{containers: map[string]*routeContainer{}, failDelete: map[string]bool{}}
	return newFakeDockerBackendWithConfig(t, cfg, f), f
}

// find returns the container with this name or ID. The caller holds mu.
func (f *routeDocker) find(ref string) (string, *routeContainer) {
	for name, c := range f.containers {
		if name == ref || c.id == ref {
			return name, c
		}
	}
	return "", nil
}

// proxies returns the running egress proxies by task.
func (f *routeDocker) proxies() map[string]*routeContainer {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]*routeContainer{}
	for name, c := range f.containers {
		if task, ok := strings.CutPrefix(name, "artex-egress-"); ok && c.running {
			cp := *c
			out[task] = &cp
		}
	}
	return out
}

func (f *routeDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	f.mu.Lock()
	defer f.mu.Unlock()
	if ref, ok := strings.CutPrefix(p, "/containers/"); ok && ref != "create" && ref != "json" {
		ref, action, _ := strings.Cut(ref, "/")
		name, c := f.find(ref)
		if c == nil {
			http.Error(w, `{"message":"no such container"}`, http.StatusNotFound)
			return
		}
		switch r.Method + " " + action {
		case "DELETE ":
			if f.failDelete[name] {
				http.Error(w, `{"message":"cannot remove"}`, http.StatusInternalServerError)
				return
			}
			delete(f.containers, name)
			w.WriteHeader(http.StatusNoContent)
		case "POST start":
			if hook := f.onStart; hook != nil {
				f.mu.Unlock()
				hook(name)
				f.mu.Lock()
			}
			if c.running {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			c.running = true
			w.WriteHeader(http.StatusNoContent)
		case "GET json":
			var spec struct {
				Labels     map[string]string
				HostConfig map[string]any
			}
			_ = json.Unmarshal([]byte(c.body), &spec)
			nets := map[string]any{}
			for _, n := range []string{"artex-task-n1", "artex-task-n2", "capture-net"} {
				nets[n] = map[string]string{"IPAddress": "172.30.0.9"}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Id": c.id, "Config": map[string]any{"Labels": spec.Labels}, "HostConfig": spec.HostConfig,
				"NetworkSettings": map[string]any{"Networks": nets}})
		case "POST exec":
			body, _ := io.ReadAll(r.Body)
			f.execs = append(f.execs, string(body))
			_, _ = io.WriteString(w, `{"Id":"exec-1"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
		return
	}
	switch r.Method + " " + p {
	case "GET /_ping", "POST /exec/exec-1/start":
	case "GET /exec/exec-1/json":
		_, _ = io.WriteString(w, `{"ExitCode":0,"Running":false}`)
	case "GET /networks":
		_, _ = io.WriteString(w, `[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"}]}},
			{"Name":"capture-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.19.0.0/16"}]}}]`)
	case "GET /containers/json":
		list := []any{}
		for _, c := range f.containers {
			var spec struct{ Labels map[string]string }
			_ = json.Unmarshal([]byte(c.body), &spec)
			list = append(list, map[string]any{"Id": c.id, "Labels": spec.Labels})
		}
		_ = json.NewEncoder(w).Encode(list)
	case "POST /containers/create":
		name := r.URL.Query().Get("name")
		if f.containers[name] != nil {
			http.Error(w, `{"message":"name in use"}`, http.StatusConflict)
			return
		}
		body, _ := io.ReadAll(r.Body)
		f.seq++
		id := fmt.Sprintf("%064x", f.seq)
		f.containers[name] = &routeContainer{id: id, body: string(body)}
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": id})
	default:
		if task, ok := strings.CutPrefix(p, "/networks/artex-task-"); ok && r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(),
				"Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: task}})
			return
		}
		if p == "/networks/egress-net" && r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{}`)
			return
		}
		if p == "/networks/capture-net" && r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions()})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

var routeTestScope = []string{"203.0.113.0/24"}

func routeExec(b *DockerBackend, task string, r *EgressRoute) error {
	_, err := b.Exec(context.Background(), task, ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeCIDRs: routeTestScope, Route: r})
	return err
}

// proxySpecBeforeVPN is the create request of a task's egress proxy as it was
// before the VPN route existed, with the paths and the random token replaced.
const proxySpecBeforeVPN = `{"Env":["ARTEX_TASK_ID=n1","ARTEX_SCOPE_DOMAINS=","ARTEX_SCOPE_CIDRS=203.0.113.0/24","ARTEX_DENY_RULES=[]","ARTEX_PROXY_PORT=3128","ARTEX_SOCKS_PORT=1080","ARTEX_EGRESS_LOG_PATH=/audit/egress.jsonl","ARTEX_NEVER_CIDRS=NEVER","ARTEX_ADB_ALLOW_ENDPOINTS=","ARTEX_PANEL_DIAL_PORT=3130","ARTEX_PANEL_DIAL_TOKEN=TOKEN"],"HostConfig":{"Binds":["ROOT/n1:/audit:rw"],"CapDrop":["ALL"],"Memory":268435456,"NanoCpus":500000000,"NetworkMode":"artex-task-n1","PidsLimit":128,"ReadonlyRootfs":true,"SecurityOpt":["no-new-privileges:true"]},"Image":"artex-egress-proxy:local","Labels":{"artex.component":"egress-proxy","artex.managed_by":"artex-runner","artex.task":"n1"},"User":"10001:10001"}`

// Without ARTEX_VPN_TOKEN nothing changes in the container of the egress proxy,
// whether or not the panel names the direct route.
func TestNoTokenKeepsProxySpecUnchanged(t *testing.T) {
	for name, route := range map[string]*EgressRoute{"no route": nil, "direct": {Mode: RouteDirect}} {
		b, f := newRouteDocker(t, DockerConfig{})
		if err := routeExec(b, "n1", route); err != nil {
			t.Fatal(err)
		}
		proxy := f.proxies()["n1"]
		if proxy == nil {
			t.Fatal("no egress proxy")
		}
		never, _, err := b.proxyNeverList(context.Background(), "artex-task-n1", false)
		if err != nil {
			t.Fatal(err)
		}
		got := strings.ReplaceAll(proxy.body, `\\`, "/")
		got = strings.ReplaceAll(got, strings.ReplaceAll(b.cfg.AuditRoot, `\`, "/"), "ROOT")
		got = strings.ReplaceAll(got, "="+never, "=NEVER")
		got = regexp.MustCompile(EnvPanelDialToken+`=[0-9a-f]+`).ReplaceAllString(got, EnvPanelDialToken+"=TOKEN")
		if strings.TrimSpace(got) != proxySpecBeforeVPN {
			t.Errorf("%s: spec of the egress proxy:\n%s\nwant\n%s", name, got, proxySpecBeforeVPN)
		}
		if b.VPNSupported() {
			t.Errorf("%s: VPNSupported without a token", name)
		}
		if err := routeExec(b, "n1", vpnRoute("i1")); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: route vpn without a token: %v, want ErrBadRequest", name, err)
		}
		if err := b.SetEgressRoute(context.Background(), *vpnRoute("i1")); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: SetEgressRoute vpn without a token: %v, want ErrBadRequest", name, err)
		}
	}
}

const routeTestToken = "vpn-s3cr3t/with:odd@characters%-0123456789"

func vpnRoute(instance string) *EgressRoute {
	return &EgressRoute{Mode: RouteVPN, Instance: instance}
}

var directRoute = &EgressRoute{Mode: RouteDirect}

func newVPNBackend(t *testing.T, mods ...func(*DockerConfig)) (*DockerBackend, *routeDocker) {
	t.Helper()
	cfg := DockerConfig{VPNToken: routeTestToken, VPNSocksAddr: "artex-vpn:1080"}
	for _, m := range mods {
		m(&cfg)
	}
	return newRouteDocker(t, cfg)
}

func setRoute(t *testing.T, b *DockerBackend, r *EgressRoute) {
	t.Helper()
	if err := b.SetEgressRoute(context.Background(), *r); err != nil {
		t.Fatalf("SetEgressRoute(%+v): %v", *r, err)
	}
}

// direct reports whether a proxy container connects to targets itself.
func (c *routeContainer) direct() bool { return c.envValue(EnvEgressUpstreamProxy) == "" }

func TestRouteChangeRemovesProxiesBeforeAnswer(t *testing.T) {
	b, f := newVPNBackend(t)
	setRoute(t, b, directRoute)
	for _, task := range []string{"n1", "n2"} {
		if err := routeExec(b, task, directRoute); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.proxies(); len(got) != 2 || !got["n1"].direct() {
		t.Fatalf("proxies before: %v", got)
	}
	// A proxy that cannot be removed still carries the old route.
	f.mu.Lock()
	f.failDelete["artex-egress-n1"] = true
	f.mu.Unlock()
	if err := b.SetEgressRoute(context.Background(), *vpnRoute("i1")); err == nil {
		t.Fatal("success with a proxy of the old route left")
	}
	if got := f.proxies(); len(got) != 1 || got["n1"] == nil {
		t.Fatalf("proxies after the failed change: %v, want only n1", got)
	}
	// No task goes on until the old proxy is gone, the right route or not.
	for _, r := range []*EgressRoute{vpnRoute("i1"), directRoute} {
		if err := routeExec(b, "n2", r); err == nil {
			t.Errorf("Exec with %+v succeeded with a proxy of the old route left", *r)
		}
	}
	f.mu.Lock()
	delete(f.failDelete, "artex-egress-n1")
	f.mu.Unlock()
	setRoute(t, b, vpnRoute("i1"))
	if got := f.proxies(); len(got) != 0 {
		t.Fatalf("proxies when SetEgressRoute answers: %v", got)
	}
	if err := routeExec(b, "n1", vpnRoute("i1")); err != nil {
		t.Fatal(err)
	}
	if got := f.proxies()["n1"]; got == nil || got.direct() {
		t.Error("the next request built no VPN proxy")
	}
	setRoute(t, b, directRoute)
	if got := f.proxies(); len(got) != 0 {
		t.Errorf("proxies after the way back: %v", got)
	}
}

func TestNewInstanceRecreatesProxy(t *testing.T) {
	b, f := newVPNBackend(t)
	setRoute(t, b, vpnRoute("i1"))
	if err := routeExec(b, "n1", vpnRoute("i1")); err != nil {
		t.Fatal(err)
	}
	first := f.proxies()["n1"].id
	// Only SetEgressRoute replaces an instance: of two instances in requests, the
	// runner cannot tell which one is older.
	if err := routeExec(b, "n1", vpnRoute("i2")); !errors.Is(err, ErrEgressRoute) {
		t.Errorf("request with another instance: %v, want ErrEgressRoute", err)
	}
	if got := f.proxies()["n1"]; got == nil || got.id != first {
		t.Error("a refused request changed the proxy")
	}
	setRoute(t, b, vpnRoute("i2"))
	if got := f.proxies(); len(got) != 0 {
		t.Errorf("proxies of the old instance: %v", got)
	}
	if err := routeExec(b, "n1", vpnRoute("i2")); err != nil {
		t.Fatal(err)
	}
	if got := f.proxies()["n1"]; got == nil || got.id == first || got.direct() {
		t.Errorf("proxy %+v, want a new one through the VPN", got)
	}
}

func TestSameRouteKeepsProxy(t *testing.T) {
	for _, r := range []*EgressRoute{directRoute, vpnRoute("i1")} {
		b, f := newVPNBackend(t)
		setRoute(t, b, r)
		var id string
		for i := range 3 {
			if err := routeExec(b, "n1", r); err != nil {
				t.Fatal(err)
			}
			got := f.proxies()["n1"]
			if got == nil || i > 0 && got.id != id {
				t.Fatalf("%+v, request %d: proxy %+v, want %s", *r, i, got, id)
			}
			id = got.id
			setRoute(t, b, r)
			if _, err := b.EnsureEgressDial(context.Background(), "n1", EgressDialRequest{ScopeCIDRs: routeTestScope, Route: r}); err != nil {
				t.Fatal(err)
			}
			// The first panel dial attaches the proxy to the capture network.
			id = f.proxies()["n1"].id
		}
	}
}

// The comparison counts when a removal was missed: SetEgressRoute removes the
// proxies of other routes itself.
func TestProxyOfAnotherRouteIsNotReused(t *testing.T) {
	b, f := newVPNBackend(t)
	setRoute(t, b, vpnRoute("i1"))
	calls := map[string]func() error{
		"exec": func() error { return routeExec(b, "n1", vpnRoute("i1")) },
		"panel dial": func() error {
			_, err := b.EnsureEgressDial(context.Background(), "n1", EgressDialRequest{ScopeCIDRs: routeTestScope, Route: vpnRoute("i1")})
			return err
		},
	}
	for _, name := range []string{"exec", "panel dial", "exec"} {
		if err := calls[name](); err != nil {
			t.Fatal(err)
		}
		kept := f.proxies()["n1"].id
		if err := calls[name](); err != nil {
			t.Fatal(err)
		}
		if got := f.proxies()["n1"]; got.id != kept {
			t.Fatalf("%s: the proxy of the same route was replaced", name)
		}
		for _, old := range []EgressRoute{*directRoute, {}, *vpnRoute("i0")} {
			before := f.proxies()["n1"].id
			b.tasks["n1"].proxyRoute = old
			if err := calls[name](); err != nil {
				t.Fatal(err)
			}
			if got := f.proxies()["n1"]; got == nil || got.id == before || got.direct() {
				t.Errorf("%s with a proxy of %+v: it was used again or replaced by a direct one", name, old)
			}
		}
	}
}

// routeCalls are the three requests that can build an egress proxy.
func routeCalls(b *DockerBackend, r *EgressRoute) map[string]error {
	ctx := context.Background()
	_, dial := b.EnsureEgressDial(ctx, "n1", EgressDialRequest{ScopeCIDRs: routeTestScope, Route: r})
	_, mcp := b.MCP(ctx, "n1", MCPRequest{Server: "s", Method: "list", TimeoutMS: 1000, ScopeCIDRs: routeTestScope, Route: r})
	return map[string]error{"exec": routeExec(b, "n1", r), "egress-dial": dial, "mcp": mcp}
}

func withMCPProfile(c *DockerConfig) {
	c.MCPProfiles = map[string]MCPProfile{"s": {Image: "i", Command: "/s", MemoryMiB: 128}}
}

func TestMissingRouteRefusedWhenVPNConfigured(t *testing.T) {
	for _, set := range []*EgressRoute{nil, directRoute, vpnRoute("i1")} {
		b, f := newVPNBackend(t, withMCPProfile)
		if set != nil {
			setRoute(t, b, set)
		}
		for name, err := range routeCalls(b, nil) {
			if !errors.Is(err, ErrBadRequest) {
				t.Errorf("%s without a route: %v, want ErrBadRequest", name, err)
			}
		}
		if got := f.proxies(); len(got) != 0 {
			t.Errorf("proxies: %v", got)
		}
	}
}

// Only SetEgressRoute can open the direct route. A request that was on its way
// during a change, or that reaches a restarted runner, cannot.
func TestRequestNeverOpensTheDirectRoute(t *testing.T) {
	b, f := newVPNBackend(t, withMCPProfile)
	refused := func(when string) {
		t.Helper()
		for name, err := range routeCalls(b, directRoute) {
			if !errors.Is(err, ErrEgressRoute) {
				t.Errorf("%s: %s with route direct: %v, want ErrEgressRoute", when, name, err)
			}
		}
		for task, c := range f.proxies() {
			if c.direct() {
				t.Errorf("%s: direct proxy of %s", when, task)
			}
		}
	}
	refused("unknown route")
	// A restarted runner learns the VPN route from a request.
	if err := routeExec(b, "n1", vpnRoute("i1")); err != nil {
		t.Fatal(err)
	}
	refused("learned route")
	setRoute(t, b, vpnRoute("i2"))
	refused("after SetEgressRoute")
	setRoute(t, b, directRoute)
	if err := routeExec(b, "n1", directRoute); err != nil {
		t.Fatal(err)
	}
	// The way to the VPN is open to a request, and takes every proxy with it.
	if err := routeExec(b, "n2", vpnRoute("i2")); err != nil {
		t.Fatal(err)
	}
	if got := f.proxies(); len(got) != 1 || got["n2"] == nil || got["n2"].direct() {
		t.Errorf("proxies after a request moved the runner to the VPN: %v", got)
	}
	refused("moved by a request")
}

// A proxy that the runner did not build in this process has an unknown route.
func TestRecoveredProxyIsRemovedOnRouteChange(t *testing.T) {
	b, f := newVPNBackend(t)
	setRoute(t, b, directRoute)
	if err := routeExec(b, "n1", directRoute); err != nil {
		t.Fatal(err)
	}
	restarted := NewDockerBackend(b.cfg)
	f.mu.Lock()
	f.failDelete["artex-egress-n1"] = true
	f.mu.Unlock()
	if _, err := restarted.Recover(context.Background()); err == nil {
		t.Error("Recover hides a proxy that is left with an unknown route")
	}
	for _, r := range []*EgressRoute{directRoute, vpnRoute("i1")} {
		if err := restarted.SetEgressRoute(context.Background(), *r); err == nil {
			t.Errorf("SetEgressRoute(%+v) hides a proxy with an unknown route", *r)
		}
	}
	f.mu.Lock()
	delete(f.failDelete, "artex-egress-n1")
	f.mu.Unlock()
	setRoute(t, restarted, directRoute)
	if got := f.proxies(); len(got) != 0 {
		t.Errorf("proxies: %v", got)
	}
}

// SetEgressRoute waits for a proxy that is being built with the old route.
func TestRouteChangeWaitsForAProxyBeingBuilt(t *testing.T) {
	b, f := newVPNBackend(t)
	setRoute(t, b, directRoute)
	starting, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.onStart = func(name string) {
		if name == "artex-egress-n1" {
			once.Do(func() { close(starting); <-release })
		}
	}
	execDone := make(chan error, 1)
	go func() { execDone <- routeExec(b, "n1", directRoute) }()
	<-starting
	setDone := make(chan error, 1)
	go func() { setDone <- b.SetEgressRoute(context.Background(), *vpnRoute("i1")) }()
	select {
	case err := <-setDone:
		close(release)
		t.Fatalf("SetEgressRoute answered %v while a direct proxy was starting", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if err := <-setDone; err != nil {
		t.Fatal(err)
	}
	if c := f.proxies()["n1"]; c != nil && c.direct() {
		t.Error("a direct proxy is left after SetEgressRoute answered")
	}
	<-execDone // it lost its proxy or not, depending on when it ran
}

// Whatever requests run meanwhile, no direct proxy runs when the change to the
// VPN has answered.
func TestRouteChangeUnderLoad(t *testing.T) {
	b, f := newVPNBackend(t)
	setRoute(t, b, directRoute)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	defer wg.Wait()
	defer close(stop)
	for i := range 8 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					_ = routeExec(b, []string{"n1", "n2"}[i%2], directRoute)
				}
			}
		})
	}
	for i := range 40 {
		time.Sleep(time.Millisecond)
		setRoute(t, b, vpnRoute("i"+strconv.Itoa(i)))
		for task, c := range f.proxies() {
			if c.direct() {
				t.Fatalf("round %d: direct proxy of %s after SetEgressRoute answered", i, task)
			}
		}
		setRoute(t, b, directRoute)
	}
}

func TestVPNRouteProxyEnv(t *testing.T) {
	capture := &ExecCapture{CACertPEM: "ca", Token: "capture-token"}
	for _, chained := range []bool{false, true} {
		b, f := newVPNBackend(t, func(c *DockerConfig) {
			if chained {
				c.CaptureUpstream = "artex:8788"
			}
		})
		if !b.VPNSupported() {
			t.Error("VPNSupported is false")
		}
		var envs [2]*routeContainer
		for i, r := range []*EgressRoute{directRoute, vpnRoute("i1")} {
			setRoute(t, b, r)
			_, err := b.Exec(context.Background(), "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeCIDRs: routeTestScope, Capture: capture, Route: r})
			if err != nil {
				t.Fatal(err)
			}
			envs[i] = f.proxies()["n1"]
		}
		direct, vpn := envs[0], envs[1]
		if s := strings.Join(direct.env(), "\n"); strings.Contains(s, "s3cr3t") || strings.Contains(s, "VPN") || strings.Contains(s, "UPSTREAM_PROXY") {
			t.Errorf("proxy on route direct: %s", s)
		}
		u, err := ParseUpstreamProxy(vpn.envValue(EnvEgressUpstreamProxy))
		if err != nil {
			t.Fatal(err)
		}
		if pass, _ := u.User.Password(); u.Scheme != "socks5" || u.Host != "artex-vpn:1080" || u.User.Username() != vpnapi.SocksUser || pass != routeTestToken {
			t.Error("the upstream proxy is not the SOCKS5 server of artex-vpn")
		}
		if got := vpn.envValue(EnvEgressVPNDNS); got != "1" {
			t.Errorf("%s = %q, want 1", EnvEgressVPNDNS, got)
		}
		// The recording proxy sends a connection back to the direct leg of this
		// proxy, so the chain stays as on the direct route.
		for _, k := range []string{EnvCaptureUpstream, EnvCaptureToken, "ARTEX_CAPTURE_DIRECT_PORT"} {
			if a, b := direct.envValue(k), vpn.envValue(k); a != b || (a != "") != chained {
				t.Errorf("capture %v: %s is %q on route direct, %q on route vpn", chained, k, a, b)
			}
		}
		// An image from before the upstream proxy, and one from before the DNS
		// setting, which drops the first entry, both refuse the scope.
		scope := ParseCSV(vpn.envValue("ARTEX_SCOPE_CIDRS"))
		for range 2 {
			if _, err := NewEgressPolicy("n1", nil, scope, nil); err == nil {
				t.Errorf("an older image starts with the scope %q", scope)
			}
			scope = slices.DeleteFunc(scope, func(s string) bool { return s == EgressNeedsUpstream })
		}
		f.mu.Lock()
		worker := f.containers["artex-worker-n1"].body
		f.mu.Unlock()
		if strings.Contains(worker, "s3cr3t") || strings.Contains(worker, "artex-vpn") {
			t.Errorf("container of the worker: %s", worker)
		}
	}
}

// The bridge in an MCP container may be older than the runner and refuse a field
// it does not know.
func TestRouteStaysOutOfTheMCPBridge(t *testing.T) {
	b, f := newVPNBackend(t, withMCPProfile)
	setRoute(t, b, vpnRoute("i1"))
	if err := routeCalls(b, vpnRoute("i1"))["mcp"]; err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, body := range f.execs {
		var spec struct{ Cmd []string }
		_ = json.Unmarshal([]byte(body), &spec)
		i := slices.Index(spec.Cmd, "--call")
		if i < 0 {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(strings.Join(spec.Cmd[i+1:], ""))
		if err != nil || !strings.Contains(string(raw), `"method":"list"`) || strings.Contains(string(raw), "route") {
			t.Errorf("request to the bridge: %s, %v", raw, err)
		}
		return
	}
	t.Errorf("no request to the bridge in %q", f.execs)
}

// The operator's own upstream proxy and the VPN exclude each other.
func TestVPNRouteRefusedWithUpstreamProxy(t *testing.T) {
	b, f := newVPNBackend(t, withMCPProfile, func(c *DockerConfig) { c.EgressUpstreamProxy = "http://proxy.example:3128" })
	if b.VPNSupported() {
		t.Error("VPNSupported with an upstream proxy")
	}
	if err := b.SetEgressRoute(context.Background(), *vpnRoute("i1")); !errors.Is(err, ErrBadRequest) {
		t.Errorf("SetEgressRoute: %v, want ErrBadRequest", err)
	}
	for name, err := range routeCalls(b, vpnRoute("i1")) {
		if !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: %v, want ErrBadRequest", name, err)
		}
	}
	setRoute(t, b, directRoute)
	if err := routeExec(b, "n1", directRoute); err != nil {
		t.Fatal(err)
	}
	if got := f.proxies()["n1"].envValue(EnvEgressUpstreamProxy); got != "http://proxy.example:3128" {
		t.Errorf("upstream proxy %q", got)
	}
}

func TestKubernetesRefusesVPNRoute(t *testing.T) {
	kf, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, kf, srv)
	ctx := context.Background()
	if err := b.SetEgressRoute(ctx, *vpnRoute("i1")); !errors.Is(err, ErrBadRequest) {
		t.Errorf("SetEgressRoute: %v, want ErrBadRequest", err)
	}
	if err := b.SetEgressRoute(ctx, *directRoute); err != nil {
		t.Errorf("SetEgressRoute direct: %v", err)
	}
	if _, err := b.Exec(ctx, "n1", ExecRequest{Argv: []string{"true"}, Route: vpnRoute("i1")}); !errors.Is(err, ErrBadRequest) {
		t.Errorf("Exec: %v, want ErrBadRequest", err)
	}
	if _, err := b.EnsureEgressDial(ctx, "n1", EgressDialRequest{Route: vpnRoute("i1")}); !errors.Is(err, ErrBadRequest) || !strings.Contains(err.Error(), "VPN") {
		t.Errorf("EnsureEgressDial: %v, want ErrBadRequest for the route", err)
	}
	kf.mu.Lock()
	defer kf.mu.Unlock()
	if len(kf.ops) != 0 {
		t.Errorf("objects changed: %v", kf.ops)
	}
}

func TestValidateEgressRoute(t *testing.T) {
	for _, good := range []EgressRoute{{Mode: "direct"}, {Mode: "vpn", Instance: "a"}, {Mode: "vpn", Instance: strings.Repeat("aZ9_-", 12) + "aaaa"}} {
		if err := ValidateEgressRoute(good); err != nil {
			t.Errorf("%+v: %v", good, err)
		}
	}
	for _, bad := range []EgressRoute{{}, {Mode: "VPN", Instance: "a"}, {Mode: "vpn "}, {Mode: "proxy"}, {Mode: "vpn"}, {Mode: "direct", Instance: "a"},
		{Mode: "vpn", Instance: strings.Repeat("a", 65)}, {Mode: "vpn", Instance: "a b"}, {Mode: "vpn", Instance: "a\n"}, {Mode: "vpn", Instance: "é"}} {
		if err := ValidateEgressRoute(bad); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%+v: %v, want ErrBadRequest", bad, err)
		}
		if err := ValidateExecRequest(&ExecRequest{Argv: []string{"true"}, Route: &bad}); !errors.Is(err, ErrBadRequest) {
			t.Errorf("exec request with %+v: %v, want ErrBadRequest", bad, err)
		}
	}
}

// The panel's client, the HTTP API and the backend together.
func TestEgressRouteAPI(t *testing.T) {
	b, f := newVPNBackend(t, withMCPProfile)
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	rs, err := NewRunnerServer("tok", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	ctx, c := context.Background(), NewClient(srv.URL, "tok")
	if h, err := c.Health(ctx); err != nil || !h.VPNSupported {
		t.Errorf("health: vpn_supported %v, %v", h.VPNSupported, err)
	}
	// The panel can tell this refusal from an outage, which would pause the task.
	exec := ExecRequest{Argv: []string{"true"}, ScopeCIDRs: routeTestScope, Route: directRoute}
	if _, err := c.Exec(ctx, "n1", exec); !errors.Is(err, ErrEgressRoute) || IsUnavailable(err) {
		t.Errorf("Exec with an unknown route: %v, want ErrEgressRoute", err)
	}
	if err := c.SetEgressRoute(ctx, EgressRoute{Mode: "vpn"}); !errors.Is(err, ErrBadRequest) {
		t.Errorf("SetEgressRoute without an instance: %v, want ErrBadRequest", err)
	}
	if err := c.SetEgressRoute(ctx, *directRoute); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "n1", exec); err != nil {
		t.Fatal(err)
	}
	if _, err := c.EnsureEgressDial(ctx, "n1", EgressDialRequest{ScopeCIDRs: routeTestScope, Route: directRoute}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.MCP(ctx, "n1", MCPRequest{Server: "s", Method: "list", TimeoutMS: 1000, Route: vpnRoute("a b")}); !errors.Is(err, ErrBadRequest) {
		t.Errorf("MCP with a bad route: %v, want ErrBadRequest", err)
	}
	f.mu.Lock()
	f.failDelete["artex-egress-n1"] = true
	f.mu.Unlock()
	if err := c.SetEgressRoute(ctx, *vpnRoute("i1")); err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Errorf("SetEgressRoute with a proxy that stays: %v", err)
	}
	for body, want := range map[string]int{
		`{"mode":"vpn","instance":"i1","token":"x"}`: 400, `{"mode":"direct"} {}`: 400, `{}`: 400, `x`: 400,
	} {
		req := httptest.NewRequest(http.MethodPost, "/v1/egress-route", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer tok")
		rec := httptest.NewRecorder()
		if rs.Handler().ServeHTTP(rec, req); rec.Code != want {
			t.Errorf("%s: %d %s, want %d", body, rec.Code, rec.Body, want)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/egress-route", strings.NewReader(`{"mode":"direct"}`))
	rec := httptest.NewRecorder()
	if rs.Handler().ServeHTTP(rec, req); rec.Code != http.StatusUnauthorized {
		t.Errorf("without a runner token: %d", rec.Code)
	}
	if strings.Contains(logs.String(), "s3cr3t") {
		t.Errorf("log holds the token:\n%s", logs.String())
	}
}

// vpnServer is artex-vpn as an egress proxy sees it: SOCKS5 with the token, a DNS
// relay behind a fixed name, and tunnels to addresses, all of which end at target.
type vpnServer struct {
	mu      sync.Mutex
	names   []string // looked up
	tunnels []string
}

func (v *vpnServer) serve(target string) func(net.Conn) {
	return func(c net.Conn) {
		read := func(n int) []byte {
			b := make([]byte, n)
			_, _ = io.ReadFull(c, b)
			return b
		}
		read(int(read(2)[1]))
		_, _ = c.Write([]byte{5, 2})
		user := read(int(read(2)[1]))
		pass := read(int(read(1)[0]))
		if string(user) != vpnapi.SocksUser || string(pass) != routeTestToken {
			_, _ = c.Write([]byte{1, 1})
			return
		}
		_, _ = c.Write([]byte{1, 0})
		var host string
		switch read(4)[3] {
		case 1:
			host = net.IP(read(4)).String()
		case 3:
			host = string(read(int(read(1)[0])))
		}
		port := read(2)
		addr := net.JoinHostPort(host, strconv.Itoa(int(port[0])<<8|int(port[1])))
		if addr != vpnapi.DNSHost+":53" {
			v.mu.Lock()
			v.tunnels = append(v.tunnels, addr)
			v.mu.Unlock()
			up, err := net.Dial("tcp", target)
			if err != nil {
				return
			}
			defer up.Close()
			_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
			relayBidirectional(c, c, up)
			return
		}
		_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		conn := &dns.Conn{Conn: c}
		for {
			q, err := conn.ReadMsg()
			if err != nil {
				return
			}
			name := q.Question[0].Name
			v.mu.Lock()
			v.names = append(v.names, name)
			v.mu.Unlock()
			r := new(dns.Msg).SetReply(q)
			if name != "in-scope.example." {
				r.Rcode = dns.RcodeNameError
			} else if q.Question[0].Qtype == dns.TypeA {
				rr, _ := dns.NewRR(name + " 60 IN A 203.0.113.80")
				r.Answer = []dns.RR{rr}
			}
			if conn.WriteMsg(r) != nil {
				return
			}
		}
	}
}

// On the VPN route every lookup of a target goes through the VPN, over each way
// into the egress proxy, and the VPN's failure is not made up for elsewhere.
func TestEgressProxyResolvesThroughVPN(t *testing.T) {
	var local atomic.Int32
	old := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		local.Add(1)
		return nil, errors.New("local DNS")
	}}
	defer func() { net.DefaultResolver = old }()

	echo := serveProxy(t, func(c net.Conn) { _, _ = io.Copy(c, c) }).String()
	v := &vpnServer{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); v.serve(echo)(c) }()
		}
	}()
	pol, err := NewEgressPolicy("t", []string{"example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	throughUpstream(t, pol, "socks5", netip.MustParseAddrPort(ln.Addr().String()), false)
	pol.upstream.user = url.UserPassword(vpnapi.SocksUser, routeTestToken)
	if err := pol.UseVPNResolver(); err != nil {
		t.Fatal(err)
	}
	// The policy of a reload must not bring the local resolver back.
	fresh := *pol
	fresh.Resolver, fresh.upstream = nil, nil
	reloading := *pol
	reloading.Reload = func(context.Context) (*EgressPolicy, error) { return &fresh, nil }

	for _, p := range []*EgressPolicy{pol, &reloading} {
		proxy := httptest.NewServer(NewEgressProxy(p))
		conn, br, resp := connect(t, proxy.Listener.Addr().String(), "in-scope.example:7")
		if resp.StatusCode != http.StatusOK {
			t.Fatal(resp.Status)
		}
		echoes(t, conn, br)
		conn.Close()
		proxy.Close()
		pinned := netip.MustParseAddr("203.0.113.80")
		if _, err := p.CheckPinned(context.Background(), "in-scope.example", 7, pinned, "panel"); err != nil {
			t.Errorf("CheckPinned: %v", err)
		}
		_, err := p.Check(context.Background(), "missing.example", 7, "http")
		if !errors.Is(err, ErrEgressDNS) || strings.Contains(err.Error(), "127.0.0.1") {
			t.Errorf("name the VPN does not know: %v", err)
		}
	}
	ln.Close()
	if _, err := pol.Check(context.Background(), "in-scope.example", 7, "http"); !errors.Is(err, ErrEgressDNS) ||
		strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "s3cr3t") {
		t.Errorf("without the VPN: %v, want a failed lookup without addresses", err)
	}
	if n := local.Load(); n != 0 {
		t.Errorf("%d queries reached the default resolver", n)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if !slices.Equal(v.tunnels, []string{"203.0.113.80:7", "203.0.113.80:7"}) {
		t.Errorf("tunnels %v", v.tunnels)
	}
	for _, n := range v.names {
		if n != "in-scope.example." && n != "missing.example." {
			t.Errorf("looked up %q: only rooted names, without local search domains", n)
		}
	}
}

// Without a SOCKS5 upstream there is no way to the VPN's DNS.
func TestVPNResolverNeedsTheSOCKSUpstream(t *testing.T) {
	pol := &EgressPolicy{}
	if err := pol.UseVPNResolver(); err == nil {
		t.Error("no upstream accepted")
	}
	pol.upstream = &upstreamProxy{scheme: "http"}
	if err := pol.UseVPNResolver(); err == nil || pol.Resolver != nil {
		t.Error("an HTTP upstream accepted")
	}
}
