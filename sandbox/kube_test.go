package sandbox

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func newTestKubeBackend(t *testing.T, f *fakeKubeAPI, srv *httptest.Server, mods ...func(*KubeConfig)) *KubernetesBackend {
	t.Helper()
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte(f.token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := KubeConfig{
		APIServer:       srv.URL,
		TokenPath:       tok,
		Namespace:       f.ns,
		DataClaim:       "artex-data",
		WorkerImage:     "artex-worker:test",
		ProxyImage:      "artex-egress-proxy:test",
		WorkspaceRoot:   filepath.Join(dir, "tasks"),
		AuditRoot:       filepath.Join(dir, "audit"),
		PodReadyTimeout: 3 * time.Second,
		allowPlainHTTP:  true,
	}
	for _, m := range mods {
		m(&cfg)
	}
	b, err := NewKubernetesBackend(cfg)
	if err != nil {
		t.Fatalf("NewKubernetesBackend: %v", err)
	}
	return b
}

func execReq(argv ...string) ExecRequest {
	req := ExecRequest{Argv: argv}
	if err := ValidateExecRequest(&req); err != nil {
		panic(err)
	}
	return req
}

func TestKubeDeleteRemovesPoliciesOnlyAfterPodsAreGone(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	f.podLinger = 3 // a deleted pod stays visible (terminating) for 3 GETs
	for _, id := range []string{"t1", "t2"} {
		if _, err := b.Exec(ctx, id, execReq("true")); err != nil {
			t.Fatal(err)
		}
	}
	mark := len(f.opsSnapshot())
	if err := b.Delete(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	h := kubeTaskHash("t1")
	ops := f.opsSnapshot()[mark:]
	firstPol, gone := -1, 0
	for i, op := range ops {
		if strings.HasPrefix(op, "gone pods/") {
			gone++
		}
		if strings.HasPrefix(op, "delete networkpolicies/") && firstPol < 0 {
			firstPol = i
			if gone != 2 {
				t.Fatalf("policy deleted while a pod still ran: %v", ops)
			}
		}
	}
	if firstPol < 0 || f.obj("networkpolicies", "artex-p-"+h) != nil || f.obj("pods", "artex-w-"+h) != nil {
		t.Fatalf("delete incomplete: %v", ops)
	}

	// A pod that cannot be deleted keeps its policies, and the task stays tracked.
	h2 := kubeTaskHash("t2")
	f.failDelete["artex-w-"+h2] = true
	err := b.Delete(ctx, "t2")
	if err == nil || strings.Contains(err.Error(), "etcd") {
		t.Fatalf("failed pod delete = %v (want error without the API body)", err)
	}
	if f.obj("networkpolicies", "artex-w-"+h2) == nil || f.obj("networkpolicies", "artex-p-"+h2) == nil || b.WorkerCount() != 1 {
		t.Fatal("policies removed although the worker pod is still running")
	}
	f.failDelete = map[string]bool{}
	if err := b.Delete(ctx, "t2"); err != nil {
		t.Fatal(err)
	}
	if f.count("pods")+f.count("services")+f.count("networkpolicies") != 0 {
		t.Fatalf("objects left: %v", f.opsSnapshot())
	}
	if err := b.Delete(ctx, "t2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete of nothing = %v", err)
	}
	b.mu.Lock()
	locks := len(b.locks)
	b.mu.Unlock()
	if locks != 0 {
		t.Fatalf("%d task locks left after Delete", locks)
	}
}

func TestKubeApplyPolicyUpdatesWithResourceVersionOnlyOwnPolicy(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	h := kubeTaskHash("t1")
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	// The fake enforces the API server rule: an update without resourceVersion is 422.
	pol := b.workerPolicyObj("artex-w-"+h, &kubeTask{taskID: "t1", hash: h})
	if err := b.do(ctx, http.MethodPut, b.nsPath("networkpolicies")+"/artex-w-"+h, pol, nil); !isKubeStatus(err, http.StatusUnprocessableEntity) {
		t.Fatalf("PUT without resourceVersion = %v", err)
	}
	rv := dig(f.obj("networkpolicies", "artex-w-"+h), "metadata", "resourceVersion")
	if err := b.applyPolicy(ctx, pol); err != nil {
		t.Fatalf("409 -> PUT: %v", err)
	}
	if got := dig(f.obj("networkpolicies", "artex-w-"+h), "metadata", "resourceVersion"); got == rv {
		t.Fatal("policy not replaced")
	}

	// A same-named policy without the runner's labels is never overwritten, and the
	// failed setup leaves nothing of its own behind.
	h2 := kubeTaskHash("t2")
	f.mu.Lock()
	f.objs["networkpolicies"]["artex-p-"+h2] = map[string]any{
		"metadata": map[string]any{"name": "artex-p-" + h2, "labels": map[string]any{"app": "x"}, "resourceVersion": "1"},
		"spec":     map[string]any{"podSelector": map[string]any{"foreign": true}}}
	f.mu.Unlock()
	_, err := b.Exec(ctx, "t2", execReq("true"))
	if err == nil || !strings.Contains(err.Error(), "not managed by the runner") {
		t.Fatalf("foreign policy = %v", err)
	}
	if dig(f.obj("networkpolicies", "artex-p-"+h2), "spec", "podSelector", "foreign") != true || f.obj("networkpolicies", "artex-w-"+h2) != nil {
		t.Fatal("foreign policy replaced or own policy left behind")
	}
}

func TestKubeDeniedCIDRsExtendDefaults(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	cfg := newTestKubeBackend(t, f, srv).cfg
	cfg.ProxyDeniedCIDRs = []string{"198.51.100.7/24", "10.0.0.0/8"}
	nb, err := NewKubernetesBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join(append(slices.Clone(DefaultProxyDeniedCIDRs), "198.51.100.0/24"), ",")
	if got := strings.Join(nb.cfg.ProxyDeniedCIDRs, ","); got != want {
		t.Fatalf("denied CIDRs = %s\nwant %s", got, want)
	}
	cfg.ProxyDeniedCIDRs = []string{"fc00::/7"}
	if _, err := NewKubernetesBackend(cfg); err == nil {
		t.Fatal("IPv6 denied CIDR accepted")
	}
	// An empty label map must not select every pod in the DNS namespace.
	cfg.ProxyDeniedCIDRs, cfg.DNSPodLabels = nil, map[string]string{}
	if nb, err = NewKubernetesBackend(cfg); err != nil || nb.cfg.DNSPodLabels["k8s-app"] != "kube-dns" {
		t.Fatalf("empty DNS labels: %v", err)
	}
}

func TestKubeScopeCannotOpenClusterRanges(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	// Without ClusterCIDRs a private scope could cover pods, services or nodes:
	// such entries are dropped, public ones kept.
	req := execReq("true")
	req.ScopeCIDRs = []string{"10.0.0.0/8", "0.0.0.0/0", "203.0.113.0/24", "172.20.1.1", "fd00::/8", "::ffff:10.0.0.0/104"}
	if _, err := b.Exec(context.Background(), "t1", req); err != nil {
		t.Fatal(err)
	}
	h := kubeTaskHash("t1")
	if got := envOf(dig(f.obj("pods", "artex-p-"+h), "spec", "containers", 0))["ARTEX_SCOPE_CIDRS"]; got != "203.0.113.0/24" {
		t.Fatalf("scope without cluster CIDRs = %q", got)
	}

	t.Setenv("KUBERNETES_SERVICE_HOST", "192.0.2.1")
	b = newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.ClusterCIDRs = []string{"10.42.0.0/16", "10.43.0.0/16"} })
	req.ScopeCIDRs = []string{"10.0.0.0/8", "0.0.0.0/0", "169.254.169.254"}
	if _, err := b.Exec(context.Background(), "t1", req); err != nil {
		t.Fatal(err)
	}
	blocks := map[string]string{}
	for _, blk := range dig(f.obj("networkpolicies", "artex-p-"+h), "spec", "egress", 2, "to").([]any) {
		var ex []string
		for _, e := range dig(blk, "ipBlock", "except").([]any) {
			ex = append(ex, e.(string))
		}
		blocks[dig(blk, "ipBlock", "cidr").(string)] = strings.Join(ex, ",")
	}
	if len(blocks) != 2 || blocks["10.0.0.0/8"] != "10.42.0.0/16,10.43.0.0/16" ||
		!strings.Contains(blocks["0.0.0.0/0"], "169.254.0.0/16") || !strings.Contains(blocks["0.0.0.0/0"], "192.0.2.1/32") {
		t.Fatalf("scope blocks = %v", blocks)
	}
	never := envOf(dig(f.obj("pods", "artex-p-"+h), "spec", "containers", 0))["ARTEX_NEVER_CIDRS"]
	for _, want := range []string{"169.254.0.0/16", "10.42.0.0/16", "10.43.0.0/16", "192.0.2.1/32", "fd00:ec2::254/128",
		"0.0.0.0/8", "::/128", "::ffff:0.0.0.0/96", "64:ff9b::a9fe:0/112"} {
		if !strings.Contains(never, want) {
			t.Errorf("ARTEX_NEVER_CIDRS %q lacks %s", never, want)
		}
	}

	// The proxy enforces the same list over its scope.
	pol, err := NewEgressPolicy("t1", []string{"in.example"}, []string{"10.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Never = mustParsePrefixes([]string{"10.43.0.0/16"})
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.43.0.9")}, nil
	}
	if _, err := pol.ResolveAndCheck(context.Background(), "10.43.0.1"); err == nil {
		t.Error("proxy reached a never-reachable IP inside the scope")
	}
	if _, err := pol.ResolveAndCheck(context.Background(), "in.example"); err == nil {
		t.Error("proxy reached a never-reachable IP through a scope domain")
	}
	if _, err := pol.ResolveAndCheck(context.Background(), "10.1.2.3"); err != nil {
		t.Errorf("in-scope IP denied: %v", err)
	}
}

func TestKubeIsolationProbesMustFailToConnect(t *testing.T) {
	for _, tc := range []struct {
		probe func(argv []string) bool
		what  string
	}{
		{func(a []string) bool { return strings.Contains(strings.Join(a, " "), kubeProbePublicAddr) }, "worker egress deny"},
		{func(a []string) bool { return a[0] == "bash" }, "proxy deny of the API server"},
	} {
		f, srv := newFakeKubeAPI(t)
		b := newTestKubeBackend(t, f, srv)
		b.cfg.PodReadyTimeout = time.Second
		f.execFn = func(_ string, argv []string) (string, string, int) {
			if tc.probe(argv) {
				return "", "", 1 // connected: the deny is not in effect
			}
			return "", "", 0
		}
		if _, err := b.Exec(context.Background(), "t1", execReq("true")); err == nil || !strings.Contains(err.Error(), tc.what) {
			t.Fatalf("%s: err = %v", tc.what, err)
		}
		if f.count("pods")+f.count("networkpolicies") != 0 {
			t.Fatalf("%s: objects left after failed probe", tc.what)
		}
	}
}
