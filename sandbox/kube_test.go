package sandbox

import (
	"context"
	"errors"
	"fmt"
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
	if firstPol < 0 || f.obj("networkpolicies", "artex-p-"+h) != nil || f.count("pods") != 2 {
		t.Fatalf("delete incomplete: %v", ops)
	}

	// A pod that cannot be deleted keeps its policies, and the task stays tracked.
	h2 := kubeTaskHash("t2")
	f.failDelete[b.getTask("t2").workerPod] = true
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

func TestKubeCancelledExecKeepsTask(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	// A failed pod lookup (here a cancelled request) says nothing about the pods:
	// only this exec fails, and it is not reported as the runner being unavailable.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := b.Exec(ctx, "t1", execReq("true"))
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrDockerUnavailable) || f.count("pods")+f.count("networkpolicies") != 4 || b.WorkerCount() != 1 {
		t.Fatalf("cancelled exec = %v; %d pods, %d tasks", err, f.count("pods"), b.WorkerCount())
	}
}

// A failed transport rotation must not gain the task-wide teardown authority
// the pre-split code had. With a live kept worker, a proxy create failure
// removes only what the attempt touched: the worker survives with the Service
// and its policies (egress stays refused: the Service has no proxy endpoint),
// and the next exec retries the rotation.
func TestKubeFailedRotationKeepsWorker(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	rot := execReq("true")
	rot.EgressUpstream = "http://203.0.113.10:3128"
	f.failCreate = func(kind, name string) bool { return kind == "pods" && strings.HasPrefix(name, "artex-p-") }
	if _, err := b.Exec(ctx, "t1", rot); err == nil {
		t.Fatal("the exec should fail while the API server refuses the new proxy pod")
	}
	f.failCreate = nil
	worker := ""
	for n := range f.objs["pods"] {
		if strings.HasPrefix(n, "artex-w-") {
			worker = n
		}
	}
	if worker == "" || len(f.objs["pods"]) != 1 || len(f.objs["services"]) != 1 || len(f.objs["networkpolicies"]) != 2 {
		t.Fatalf("after the failed rotation: pods=%d services=%d policies=%d (worker=%q), want the kept worker alone with its Service and both policies",
			len(f.objs["pods"]), len(f.objs["services"]), len(f.objs["networkpolicies"]), worker)
	}
	if _, err := b.Exec(ctx, "t1", rot); err != nil {
		t.Fatalf("the retry after the failed rotation: %v", err)
	}
	if len(f.objs["pods"]) != 2 {
		t.Fatalf("after the retry: pods=%d, want the kept worker plus a fresh proxy", len(f.objs["pods"]))
	}
}

// A failed rotation is only a transport failure. When the re-verification
// probes observe a denied path OPEN for the full policy window, the worker's
// own isolation is proven broken, and the keep-worker branch must not
// preserve it: the whole task goes down.
func TestKubeRotationOpenEgressTearsDownTask(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	rot := execReq("true")
	rot.EgressUpstream = "http://203.0.113.10:3128"
	f.denyFn = func(string, []string) (string, string, int) { return "artex-probe:open\n", "", 0 }
	if _, err := b.Exec(ctx, "t1", rot); err == nil {
		t.Fatal("rotation whose probes observe open egress must fail")
	}
	if got := f.count("pods"); got != 0 || b.WorkerCount() != 0 {
		t.Fatalf("after observed open egress: pods=%d tasks=%d, want full teardown", got, b.WorkerCount())
	}
}

// A proxy create that the API server committed before losing its response
// leaves a replacement pod under a name this process never recorded, so the
// tracked-name cleanup cannot find it. Before a worker may be kept, every
// proxy pod under the task label must be proven gone: the orphan is swept by
// label and the worker survives with a refused egress (no Service endpoint).
func TestKubeAmbiguousProxyCreateSweptByLabel(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	rot := execReq("true")
	rot.EgressUpstream = "http://203.0.113.10:3128"
	f.commitCreateFail = func(kind, name string) bool { return kind == "pods" && strings.HasPrefix(name, "artex-p-") }
	if _, err := b.Exec(ctx, "t1", rot); err == nil {
		t.Fatal("the exec must fail when the create response is lost")
	}
	f.commitCreateFail = nil
	var names []string
	for n := range f.objs["pods"] {
		names = append(names, n)
	}
	if len(names) != 1 || !strings.HasPrefix(names[0], "artex-w-") {
		t.Fatalf("after the ambiguous create: pods=%v, want the kept worker alone with the committed orphan swept", names)
	}
	if len(f.objs["services"]) != 1 || len(f.objs["networkpolicies"]) != 2 {
		t.Fatalf("after the ambiguous create: services=%d policies=%d, want the kept Service and both policies", len(f.objs["services"]), len(f.objs["networkpolicies"]))
	}
	if _, err := b.Exec(ctx, "t1", rot); err != nil {
		t.Fatalf("the retry after the ambiguous create: %v", err)
	}
	if len(f.objs["pods"]) != 2 {
		t.Fatalf("after the retry: pods=%d, want the kept worker plus a fresh proxy", len(f.objs["pods"]))
	}
}

// A task adopted by a restarted runner re-probes on first use. When that
// re-verification observes open egress the adopted pair is proven unisolated,
// and keeping it (rejecting only the exec) leaves live work behind a check
// that just failed: the task must go down.
func TestKubeAdoptedOpenEgressTearsDownTask(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	b2 := newTestKubeBackend(t, f, srv)
	if n, err := b2.Recover(ctx); err != nil || n != 1 {
		t.Fatalf("recover: n=%d err=%v", n, err)
	}
	f.denyFn = func(string, []string) (string, string, int) { return "artex-probe:open\n", "", 0 }
	if _, err := b2.Exec(ctx, "t1", execReq("true")); err == nil {
		t.Fatal("exec on an adopted task with observed open egress must fail")
	}
	if got := f.count("pods"); got != 0 || b2.WorkerCount() != 0 {
		t.Fatalf("after adopted re-verification observed open: pods=%d tasks=%d, want full teardown", got, b2.WorkerCount())
	}
}

// An observation of open egress is evidence, not a sample: once a deny probe
// has reported a DENIED target reachable, that holds until a blocked probe
// disproves it on the success path. Later probe failures — a probe that stops
// answering, a wrapper that stops starting — must not launder the proven
// breach back into a keepable transport failure: the worker's direct path to
// the denied target was never observed closed.
func TestKubeOpenEgressEvidenceSurvivesProbeFailure(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	rot := execReq("true")
	rot.EgressUpstream = "http://203.0.113.10:3128"
	var denyCalls int
	f.denyFn = func(string, []string) (string, string, int) {
		denyCalls++
		if denyCalls == 1 {
			return "artex-probe:open\n", "", 0
		}
		return "", "probe shell failed", 1
	}
	if _, err := b.Exec(ctx, "t1", rot); err == nil {
		t.Fatal("rotation that observed open egress must fail even when later probes fail")
	}
	if got := f.count("pods"); got != 0 || b.WorkerCount() != 0 {
		t.Fatalf("observed open egress outlives later probe failures: pods=%d tasks=%d, want full teardown", got, b.WorkerCount())
	}
}

func TestKubeOpenEgressMarkerSurvivesLostExecStatus(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	rot := execReq("true")
	rot.EgressUpstream = "http://203.0.113.10:3128"
	var denyCalls int
	f.denyFn = func(string, []string) (string, string, int) {
		denyCalls++
		if denyCalls == 1 {
			// The exec stream printed the marker and then lost its
			// status frame: the client hands back the buffered stdout
			// WITH an error (exit -1), and dropping that stdout drops
			// the evidence.
			return "artex-probe:open\n", "exec stream ended without a status", -1
		}
		return "", "probe shell failed", 1
	}
	if _, err := b.Exec(ctx, "t1", rot); err == nil {
		t.Fatal("rotation that observed open egress must fail even when the exec status was lost")
	}
	if got := f.count("pods"); got != 0 || b.WorkerCount() != 0 {
		t.Fatalf("marker seen through a lost exec status must latch: pods=%d tasks=%d, want full teardown", got, b.WorkerCount())
	}
}

// Same latch at the wrapper exit: open egress observed on the wrapped deny
// probe, then the wrapper itself refuses to start. The image defect is the
// reported cause, but the earlier breach is decisive — the task must not be
// kept.
func TestKubeOpenEgressEvidenceSurvivesWrapperFailure(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	rot := execReq("true")
	rot.EgressUpstream = "http://203.0.113.10:3128"
	var denyCalls int
	f.denyFn = func(string, []string) (string, string, int) {
		denyCalls++
		if denyCalls == 1 {
			return "artex-probe:open\n", "", 0
		}
		return "", "artex-exec-wrap: no such file", 127
	}
	_, err := b.Exec(ctx, "t1", rot)
	if err == nil {
		t.Fatal("rotation that observed open egress must fail even when the wrapper later refuses to start")
	}
	if !strings.Contains(err.Error(), "artex-exec-wrap") {
		t.Fatalf("error %q must keep reporting the wrapper failure as its cause", err)
	}
	if got := f.count("pods"); got != 0 || b.WorkerCount() != 0 {
		t.Fatalf("observed open egress outlives the wrapper failure: pods=%d tasks=%d, want full teardown", got, b.WorkerCount())
	}
}

// An IPv6 scope covering ::ffff:0:0/96 must not carry it as an except: the API
// server rejects the policy and every exec of the task fails.
func TestKubeIPv6ScopeHasNoMappedExcept(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	kt := &kubeTask{taskID: "t1", hash: kubeTaskHash("t1")}
	for _, scope := range []string{"::/0", "::/1", "::/8", "::/80"} {
		eg := dig(b.proxyPolicyObj("artex-p-"+kt.hash, kt, []string{scope}), "spec", "egress").([]any)
		blk := dig(eg[len(eg)-1], "to", 0, "ipBlock").(map[string]any)
		if blk["cidr"] != scope {
			t.Fatalf("scope %s: block %v", scope, blk)
		}
		for _, x := range blk["except"].([]string) {
			if strings.HasPrefix(x, "::ffff:") {
				t.Errorf("scope %s: IPv4-mapped except %s", scope, x)
			}
		}
	}
}

// policyAdmits reports whether an egress ipBlock of the policy admits addr.
// NetworkPolicy rules add up, so one admitting block is enough.
func policyAdmits(pol map[string]any, addr netip.Addr) bool {
	for _, rule := range dig(pol, "spec", "egress").([]any) {
		for _, peer := range dig(rule, "to").([]any) {
			blk, ok := dig(peer, "ipBlock").(map[string]any)
			if !ok || !netip.MustParsePrefix(blk["cidr"].(string)).Contains(addr) {
				continue
			}
			ex, _ := blk["except"].([]string)
			if !slices.ContainsFunc(ex, func(e string) bool { return netip.MustParsePrefix(e).Contains(addr) }) {
				return true
			}
		}
	}
	return false
}

// NAT64 (64:ff9b::/96) reaches the IPv4 address in its low 32 bits, so an IPv6
// scope covering it must not reach the IPv4 ranges the proxy denies.
func TestKubeNAT64FormsOfDeniedRangesAreNeverReachable(t *testing.T) {
	for _, c := range []struct{ v4, want string }{
		{"0.0.0.0/0", "64:ff9b::/96"},
		{"0.0.0.0/8", "64:ff9b::/104"},
		{"10.1.2.3/8", "64:ff9b::a00:0/104"},
		{"127.0.0.0/8", "64:ff9b::7f00:0/104"},
		{"224.0.0.0/4", "64:ff9b::e000:0/100"},
		{"169.254.0.0/16", "64:ff9b::a9fe:0/112"},
		{"168.63.129.16/32", "64:ff9b::a83f:8110/128"},
	} {
		if got := nat64Prefix(netip.MustParsePrefix(c.v4)).String(); got != c.want {
			t.Errorf("nat64Prefix(%s) = %s, want %s", c.v4, got, c.want)
		}
	}

	f, srv := newFakeKubeAPI(t)
	t.Setenv("KUBERNETES_SERVICE_HOST", "192.0.2.1")
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		c.ClusterCIDRs = []string{"10.42.0.0/16", "fd00:42::/56"}
		c.ProxyDeniedCIDRs = []string{"198.51.100.0/24"}
	})
	// The proxy gets the same list (ARTEX_NEVER_CIDRS). Every IPv4 range on it or
	// denied by the proxy's public rule must have its NAT64 form covered.
	never := mustParsePrefixes(ParseCSV(b.neverList()))
	v4 := mustParsePrefixes(b.cfg.ProxyDeniedCIDRs)
	for _, p := range never {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		}
	}
	for _, p := range v4 {
		n := nat64Prefix(p)
		if !slices.ContainsFunc(never, func(q netip.Prefix) bool { return q.Bits() <= n.Bits() && q.Contains(n.Addr()) }) {
			t.Errorf("never-list lacks %s, the NAT64 form of %s", n, p)
		}
	}

	const pub = "64:ff9b::cb00:710a" // 203.0.113.10
	nat64Never := []string{"64:ff9b::/104", "64:ff9b::7f00:0/104", "64:ff9b::a00:0/104", "64:ff9b::a9fe:0/112"}
	kt := &kubeTask{taskID: "t1", hash: kubeTaskHash("t1")}
	for _, c := range []struct {
		scope        string
		block        bool     // the scope block is rendered
		except       []string // excepts the block must carry
		open, closed []string
	}{
		{"::/0", true, nat64Never, []string{pub, "2001:db8::1"},
			[]string{"64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::c000:201", "64:ff9b::c633:6401", "64:ff9b::a2a:1", "fd00:42::1", "::1"}},
		{"::/1", true, nat64Never, []string{pub, "2001:db8::1"}, []string{"64:ff9b::7f00:1", "64:ff9b::a00:1"}},
		{"::/8", true, nat64Never, []string{pub}, []string{"64:ff9b::7f00:1", "64:ff9b::a00:1"}},
		{"64:ff9b::/96", true, nat64Never, []string{pub}, []string{"64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b::1", "64:ff9b::e000:1"}},
		// 169.254.0.0/16 is outside 0.0.0.0/1: its NAT64 form is no except here.
		{"64:ff9b::/97", true, nat64Never[:3], nil, []string{"64:ff9b::7f00:1", "64:ff9b::a00:1"}},
		{"64:ff9b::cb00:7100/120", true, nil, []string{pub}, []string{"64:ff9b::7f00:1"}},
		{"64:ff9b::7f00:0/104", false, nil, nil, []string{"64:ff9b::7f00:1"}},
		{"64:ff9b::a00:1/128", false, nil, nil, []string{"64:ff9b::a00:1"}},
		{"64:ff9b::a83f:8110/128", false, nil, nil, []string{"64:ff9b::a83f:8110"}},
		{"203.0.113.0/24", true, nil, []string{"203.0.113.10"}, []string{"64:ff9b::cb00:710a"}},
		{"127.0.0.0/8", false, nil, nil, []string{"127.0.0.1"}},
	} {
		pol := b.proxyPolicyObj("artex-p-"+kt.hash, kt, []string{c.scope})
		eg := dig(pol, "spec", "egress").([]any)
		var blk map[string]any
		if len(eg) == 3 {
			blk = dig(eg[2], "to", 0, "ipBlock").(map[string]any)
		}
		if (blk != nil) != c.block || blk != nil && blk["cidr"] != c.scope {
			t.Errorf("scope %s: block %v, want rendered %v", c.scope, blk, c.block)
			continue
		}
		ex, _ := blk["except"].([]string)
		for _, want := range c.except {
			if !slices.Contains(ex, want) {
				t.Errorf("scope %s: except %v lacks %s", c.scope, ex, want)
			}
		}
		if c.except == nil && len(ex) > 0 {
			t.Errorf("scope %s: unexpected except %v", c.scope, ex)
		}
		// The API server takes an except only as a strict subset of the block,
		// and reads an IPv4-mapped one as IPv4.
		v4 := func(a netip.Addr) bool { return a.Is4() || a.Is4In6() }
		for _, e := range ex {
			sp, ep := netip.MustParsePrefix(c.scope), netip.MustParsePrefix(e)
			if v4(ep.Addr()) != v4(sp.Addr()) || ep.Bits() <= sp.Bits() || !sp.Contains(ep.Addr()) {
				t.Errorf("scope %s: except %s is not a strict subset", c.scope, e)
			}
		}
		// The proxy refuses and admits the same addresses as the policy.
		proxy, err := NewEgressPolicy("t1", nil, []string{c.scope}, nil)
		if err != nil {
			t.Fatal(err)
		}
		proxy.Never = never
		for _, a := range append(slices.Clone(c.open), c.closed...) {
			want := slices.Contains(c.open, a)
			if got := policyAdmits(pol, netip.MustParseAddr(a)); got != want {
				t.Errorf("scope %s: policy admits %s = %v, want %v", c.scope, a, got, want)
			}
			if _, err := proxy.ResolveAndCheck(context.Background(), a); (err == nil) != want {
				t.Errorf("scope %s: proxy for %s: %v, want admitted %v", c.scope, a, err, want)
			}
		}
	}

	// Without ClusterCIDRs, 64:ff9b::/96 overlaps no default-denied IPv6 range and
	// is kept; its block excepts the NAT64 forms too.
	d := newTestKubeBackend(t, f, srv)
	if got := d.scopeForCluster([]string{"64:ff9b::/96"}); len(got) != 1 {
		t.Fatalf("scope without cluster CIDRs = %v", got)
	}
	pol := d.proxyPolicyObj("artex-p-"+kt.hash, kt, []string{"64:ff9b::/96"})
	if !policyAdmits(pol, netip.MustParseAddr(pub)) || policyAdmits(pol, netip.MustParseAddr("64:ff9b::a00:1")) ||
		policyAdmits(pol, netip.MustParseAddr("64:ff9b::7f00:1")) {
		t.Fatalf("64:ff9b::/96 without cluster CIDRs: %v", dig(pol, "spec", "egress", 2))
	}
}

func TestKubeWorkerPythonBytecodeEnvAndPycacheMounts(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"PYTHONPYCACHEPREFIX":     "/usr/local/lib/artex-pycache",
		"PYTHONDONTWRITEBYTECODE": "1",
		"PYTHONNOUSERSITE":        "1",
	}
	pod := f.obj("pods", b.getTask("t1").workerPod)
	ctr := dig(pod, "spec", "containers", 0)
	env := envOf(ctr)
	argv := f.lastExec()
	for k, v := range want {
		if env[k] != v {
			t.Errorf("pod env %s = %q, want %q", k, env[k], v)
		}
		if !slices.Contains(argv, k+"="+v) {
			t.Errorf("exec argv lacks %s=%s: %v", k, v, argv)
		}
	}
	if dig(ctr, "securityContext", "readOnlyRootFilesystem") != true {
		t.Fatal("worker rootfs is writable, so the prebuilt pycache is too")
	}
	vols := map[string]any{}
	for _, v := range dig(pod, "spec", "volumes").([]any) {
		vols[v.(map[string]any)["name"].(string)] = v
	}
	mounts := map[string]string{}
	for _, m := range dig(ctr, "volumeMounts").([]any) {
		mounts[m.(map[string]any)["mountPath"].(string)] = m.(map[string]any)["name"].(string)
	}
	for _, sub := range []string{"/workspace", "/tmp", "/home/exec"} {
		name, ok := mounts["/usr/local/lib/artex-pycache"+sub]
		if !ok {
			t.Errorf("no writable mount at the pycache %s subtree", sub)
			continue
		}
		if dig(vols[name], "emptyDir", "medium") != "Memory" || dig(vols[name], "emptyDir", "sizeLimit") != "64Mi" {
			t.Errorf("pycache %s volume = %v", sub, vols[name])
		}
	}
	if _, ok := mounts["/usr/local/lib/artex-pycache"]; ok {
		t.Error("the whole pycache prefix is writable")
	}
}

// TestKubeUpstreamUnreachableRejected: a global_proxy whose literal IP lies
// in a range the per-task egress NetworkPolicy never opens (default-denied,
// operator-added ProxyDeniedCIDRs) is unreachable from the proxy pod by
// construction; the task would only learn later as unexplained upstream
// failures. Fail at task creation with a message that explains the policy
// shape, and never echo the upstream credentials in it. Hostnamed upstreams
// pass: their reachability is decided at dial time and audited there.
func TestKubeUpstreamUnreachableRejected(t *testing.T) {
	const fixtureUpstreamPw = "zzpw"
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		c.ProxyDeniedCIDRs = append(c.ProxyDeniedCIDRs, "214.0.0.0/8")
	})
	ctx := context.Background()
	reach := []string{"", "http://203.0.113.10:3128", "socks5://proxy.corp.example:1080"}
	for i, up := range reach {
		req := execReq("true")
		req.EgressUpstream = up
		if _, err := b.Exec(ctx, fmt.Sprintf("t-up-ok-%d", i), req); err != nil {
			t.Fatalf("reachable upstream %q rejected: %v", up, err)
		}
	}
	cases := []string{
		// One dummy credential, shared by the fixture URL and the leak
		// assertion below, so the check proves the refusal error does not
		// echo it (concatenated: the literal must stay test-only).
		"http://admin:" + fixtureUpstreamPw + "@10.40.0.5:3128",
		"http://192.168.1.7:8080",
		"socks5://100.79.1.1:1080",
		"http://214.1.2.3:3128",
		// The per-task NetworkPolicy routes IPv4 only: no IPv6 literal
		// is reachable, whatever its address.
		"http://[2001:db8::5]:3128",
		"http://[fd00::5]:3128",
	}
	for i, up := range cases {
		req := execReq("true")
		req.EgressUpstream = up
		_, err := b.Exec(ctx, fmt.Sprintf("t-up-bad-%d", i), req)
		if err == nil {
			t.Fatalf("unreachable upstream %q accepted", up)
		}
		if !strings.Contains(err.Error(), "NetworkPolicy") {
			t.Fatalf("error must explain the NetworkPolicy shape: %v", err)
		}
		if strings.Contains(err.Error(), fixtureUpstreamPw) {
			t.Fatalf("error leaks upstream credentials: %v", err)
		}
	}
}

// Kubernetes expands $(VAR) and ${VAR} inside env values: a credential
// carrying those shapes would be rewritten inside the proxy pod, silently
// changing the transport secret. The write path rejects them; the K8s
// boundary must too, for values stored before the write-path rule, and the
// reason must not echo the credential.
func TestKubeUpstreamEnvExpansionRejected(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	// Fixtures are built from parts: credential-shaped literals do not
	// survive the way to disk verbatim.
	dollarParen := "$" + "(VARIABLE)"
	dollarBrace := "$" + "{VARIABLE}"
	for i, up := range []string{
		"http://u:" + dollarParen + "@203.0.113.11:3128",
		"socks5://u:" + dollarBrace + "@203.0.113.12:1080",
	} {
		req := execReq("true")
		req.EgressUpstream = up
		_, err := b.Exec(ctx, fmt.Sprintf("t-up-expand-%d", i), req)
		if err == nil {
			t.Fatalf("upstream with Kubernetes env-expansion shapes was accepted")
		}
		if strings.Contains(err.Error(), "u:"+dollarParen) || strings.Contains(err.Error(), "u:"+dollarBrace) {
			t.Fatalf("error leaks upstream credentials: %v", err)
		}
	}
}
