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
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDNS is a mutable resolver for the panel egress controller.
type fakeDNS struct {
	mu      sync.Mutex
	answers map[string][]string
	fail    map[string]bool
	calls   map[string]int
}

func newFakeDNS(answers map[string][]string) *fakeDNS {
	return &fakeDNS{answers: answers, fail: map[string]bool{}, calls: map[string]int{}}
}

func (d *fakeDNS) set(host string, ips ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.answers[host] = ips
}

func (d *fakeDNS) setFail(host string, fail bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.fail[host] = fail
}

func (d *fakeDNS) resolve(_ context.Context, host string) ([]netip.Addr, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls[host]++
	if d.fail[host] {
		return nil, errors.New("SERVFAIL")
	}
	var out []netip.Addr
	for _, s := range d.answers[host] {
		out = append(out, netip.MustParseAddr(s))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no such host %s", host)
	}
	return out, nil
}

type egressClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *egressClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *egressClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestPanelEgress(t *testing.T, f *fakeKubeAPI, srv *httptest.Server, dns *fakeDNS, clk *egressClock, mut func(*PanelEgressConfig)) *PanelEgressController {
	t.Helper()
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte(f.token), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := PanelEgressConfig{
		Kube:          KubeConfig{APIServer: srv.URL, TokenPath: tok, Namespace: f.ns},
		PolicyName:    "rel-artex-panel-egress-scope",
		PanelSelector: map[string]string{"app.kubernetes.io/component": "panel", "app.kubernetes.io/instance": "rel"},
		PolicyLabels:  map[string]string{"app.kubernetes.io/instance": "rel"},
		Refresh:       time.Minute,
		Retention:     time.Hour,
		Resolver:      dns.resolve,
		Now:           clk.now,
	}
	if mut != nil {
		mut(&cfg)
	}
	c, err := NewPanelEgressController(cfg)
	if err != nil {
		t.Fatalf("NewPanelEgressController: %v", err)
	}
	return c
}

// policyCIDRs returns the ipBlock CIDRs of the scope policy, failing on any rule
// shape the controller must never write.
func policyCIDRs(t *testing.T, f *fakeKubeAPI) []string {
	t.Helper()
	o := f.obj("networkpolicies", "rel-artex-panel-egress-scope")
	if o == nil {
		t.Fatal("scope policy not written")
	}
	if pt := strList(dig(o, "spec", "policyTypes")); !slices.Equal(pt, []string{"Egress"}) {
		t.Fatalf("policyTypes = %v (must not touch ingress)", pt)
	}
	if dig(o, "spec", "ingress") != nil {
		t.Fatal("scope policy has ingress rules")
	}
	rules, ok := dig(o, "spec", "egress").([]any)
	if !ok {
		t.Fatalf("egress = %#v", dig(o, "spec", "egress"))
	}
	var out []string
	for _, r := range rules {
		to, _ := dig(r, "to").([]any)
		if len(to) == 0 {
			t.Fatalf("egress rule without peers allows everything: %v", r)
		}
		if dig(r, "ports") != nil {
			t.Fatalf("scope rule restricts ports: %v", r)
		}
		for _, p := range to {
			if dig(p, "podSelector") != nil || dig(p, "namespaceSelector") != nil {
				t.Fatalf("scope rule selects pods: %v", p)
			}
			if dig(p, "ipBlock", "except") != nil {
				t.Fatalf("unexpected except: %v", p)
			}
			out = append(out, dig(p, "ipBlock", "cidr").(string))
		}
	}
	return out
}

func TestPanelEgressPolicyShape(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	dns := newFakeDNS(map[string][]string{
		"example.com":       {"93.184.215.14", "2606:2800:21f:cb07::1"},
		"www.example.com":   {"93.184.215.14"}, // duplicate address
		"api.anthropic.com": {"160.79.104.10"},
		"hooks.slack.com":   {"34.1.2.3"},
	})
	clk := &egressClock{t: time.Unix(1_700_000_000, 0)}
	c := newTestPanelEgress(t, f, srv, dns, clk, func(cfg *PanelEgressConfig) {
		cfg.ExtraHosts = []string{"hooks.slack.com"}
		cfg.ExtraCIDRs = []string{"10.20.0.0/16"}
	})
	st, err := c.ApplyPanelEgress(context.Background(), PanelEgressScope{
		Domains:      []string{"Example.COM.", "*.example.com"},
		Hostnames:    []string{"www.example.com"},
		CIDRs:        []string{"198.51.100.0/24", "203.0.113.7", "198.51.100.9/24"},
		ServiceHosts: []string{"api.anthropic.com"},
		Tasks:        2,
	})
	if err != nil {
		t.Fatal(err)
	}
	got := policyCIDRs(t, f)
	want := []string{"10.20.0.0/16", "198.51.100.0/24", "203.0.113.7/32", "34.1.2.3/32", "93.184.215.14/32", "160.79.104.10/32"}
	if !slices.Equal(got, want) {
		t.Fatalf("ipBlocks = %v\nwant      %v", got, want)
	}
	if st.State != PanelEgressEnforced || st.IPBlocks != len(want) || st.Tasks != 2 || st.Hosts != 4 {
		t.Fatalf("status = %+v", st)
	}
	if st.DeniedIPs != 1 { // the IPv6 answer
		t.Errorf("denied = %d", st.DeniedIPs)
	}
	o := f.obj("networkpolicies", "rel-artex-panel-egress-scope")
	if sel := dig(o, "spec", "podSelector", "matchLabels"); dig(sel, "app.kubernetes.io/component") != "panel" || dig(sel, "app.kubernetes.io/instance") != "rel" {
		t.Errorf("podSelector = %v", sel)
	}
	if dig(o, "metadata", "labels", LabelManagedBy) != ManagedByPanelEgress || dig(o, "metadata", "labels", "app.kubernetes.io/instance") != "rel" {
		t.Errorf("labels = %v", dig(o, "metadata", "labels"))
	}
	if dig(o, "metadata", "annotations", AnnotationEgressTask) != "2" {
		t.Errorf("annotations = %v", dig(o, "metadata", "annotations"))
	}
	// The API server rejects label/annotation keys that are not qualified names
	// (prefix: lowercase RFC 1123 subdomain); the fake does not, so check here.
	qualified := regexp.MustCompile(`^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*/)?[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$`)
	for _, field := range []string{"labels", "annotations"} {
		for k := range dig(o, "metadata", field).(map[string]any) {
			if !qualified.MatchString(k) {
				t.Errorf("%s key %q is not a valid qualified name", field, k)
			}
		}
	}

	// Pushing the same scope again does not rewrite the policy.
	before := len(f.opsSnapshot())
	if _, err := c.ApplyPanelEgress(context.Background(), PanelEgressScope{
		Domains: []string{"example.com"}, Hostnames: []string{"www.example.com"},
		CIDRs: []string{"198.51.100.0/24", "203.0.113.7"}, ServiceHosts: []string{"api.anthropic.com"}, Tasks: 2,
	}); err != nil {
		t.Fatal(err)
	}
	if ops := f.opsSnapshot(); len(ops) != before {
		t.Errorf("unchanged scope rewrote the policy: %v", ops[before:])
	}
}

func TestPanelEgressEmptyScopeAllowsNothing(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	c := newTestPanelEgress(t, f, srv, newFakeDNS(map[string][]string{}), &egressClock{t: time.Now()}, nil)
	st, err := c.ApplyPanelEgress(context.Background(), PanelEgressScope{})
	if err != nil {
		t.Fatal(err)
	}
	if got := policyCIDRs(t, f); len(got) != 0 {
		t.Fatalf("empty scope allows %v", got)
	}
	if st.State != PanelEgressEnforced || st.IPBlocks != 0 {
		t.Fatalf("status %+v", st)
	}
	// A host that does not resolve adds nothing either.
	st, err = c.ApplyPanelEgress(context.Background(), PanelEgressScope{Domains: []string{"nx.example"}})
	if err != nil || len(policyCIDRs(t, f)) != 0 || len(st.ResolveErrors) != 1 {
		t.Fatalf("unresolvable host: %+v %v %v", st, err, policyCIDRs(t, f))
	}
}

func TestPanelEgressDeniedRangesMirrorProxyPolicy(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	dns := newFakeDNS(map[string][]string{
		"internal.corp.example": {"10.1.2.3"},
		"meta.corp.example":     {"169.254.169.254"},
		"loop.corp.example":     {"127.0.0.1"},
		"cgnat.corp.example":    {"100.64.1.1"},
		"lab.corp.example":      {"192.168.5.5"},
		"pub.corp.example":      {"8.8.4.4"},
		"v6.corp.example":       {"2001:db8::1"},
	})
	c := newTestPanelEgress(t, f, srv, dns, &egressClock{t: time.Now()}, nil)
	hosts := []string{"internal.corp.example", "meta.corp.example", "loop.corp.example", "cgnat.corp.example", "lab.corp.example", "pub.corp.example", "v6.corp.example"}
	st, err := c.ApplyPanelEgress(context.Background(), PanelEgressScope{Domains: []string{"corp.example"}, Hostnames: hosts})
	if err != nil {
		t.Fatal(err)
	}
	if got := policyCIDRs(t, f); !slices.Equal(got, []string{"8.8.4.4/32"}) {
		t.Fatalf("resolved private/metadata/IPv6 allowed: %v", got)
	}
	if st.DeniedIPs != 6 {
		t.Errorf("denied = %d", st.DeniedIPs)
	}
	// An approved scope CIDR covers private addresses (and makes the /32 redundant),
	// exactly as the per-task proxy allows a scope CIDR back.
	if _, err := c.ApplyPanelEgress(context.Background(), PanelEgressScope{Domains: []string{"corp.example"}, Hostnames: hosts, CIDRs: []string{"10.1.0.0/16", "2001:db8::/32"}}); err != nil {
		t.Fatal(err)
	}
	if got := policyCIDRs(t, f); !slices.Equal(got, []string{"10.1.0.0/16", "2001:db8::/32", "8.8.4.4/32"}) {
		t.Fatalf("with scope CIDR: %v", got)
	}

	// The denied list follows sandbox.proxyDeniedCIDRs when it is set.
	f2, srv2 := newFakeKubeAPI(t)
	c2 := newTestPanelEgress(t, f2, srv2, dns, &egressClock{t: time.Now()}, func(cfg *PanelEgressConfig) {
		cfg.DeniedCIDRs = []string{"8.8.0.0/16"}
	})
	if _, err := c2.ApplyPanelEgress(context.Background(), PanelEgressScope{Hostnames: []string{"pub.corp.example", "lab.corp.example"}}); err != nil {
		t.Fatal(err)
	}
	if got := policyCIDRs(t, f2); !slices.Equal(got, []string{"192.168.5.5/32"}) {
		t.Fatalf("custom denied list: %v", got)
	}
}

func TestPanelEgressUnionDedupAndRejects(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	dns := newFakeDNS(map[string][]string{"a.example": {"203.0.113.1"}, "b.example": {"203.0.113.1", "203.0.113.2"}})
	c := newTestPanelEgress(t, f, srv, dns, &egressClock{t: time.Now()}, nil)
	st, err := c.ApplyPanelEgress(context.Background(), PanelEgressScope{
		Domains:   []string{"a.example", "A.EXAMPLE", "b.example", "bad host", "http://x.example/", "10.0.0.1", strings.Repeat("a", 254)},
		Hostnames: []string{"b.example"},
		CIDRs:     []string{"203.0.113.0/30", "203.0.113.1/30", "not-a-cidr", "300.1.1.1/8"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Both resolved addresses sit inside the scope CIDR: one block.
	if got := policyCIDRs(t, f); !slices.Equal(got, []string{"203.0.113.0/30"}) {
		t.Fatalf("ipBlocks = %v", got)
	}
	if st.Rejected != 6 {
		t.Errorf("rejected = %d, want 6 (IP literal in domains, junk hosts, bad CIDRs)", st.Rejected)
	}
	if st.Hosts != 2 {
		t.Errorf("hosts = %d", st.Hosts)
	}
	if dns.calls["a.example"] != 1 {
		t.Errorf("duplicate host resolved %d times", dns.calls["a.example"])
	}
	// Oversized pushes are refused outright.
	big := make([]string, panelEgressMaxHosts+1)
	for i := range big {
		big[i] = fmt.Sprintf("h%d.example", i)
	}
	if _, err := c.ApplyPanelEgress(context.Background(), PanelEgressScope{Hostnames: big}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("oversized push = %v", err)
	}
	if got := policyCIDRs(t, f); !slices.Equal(got, []string{"203.0.113.0/30"}) {
		t.Fatalf("refused push changed the policy: %v", got)
	}
}

func TestPanelEgressRevokeDropsImmediately(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	dns := newFakeDNS(map[string][]string{"example.com": {"93.184.215.14"}, "example.org": {"93.184.215.15"}})
	c := newTestPanelEgress(t, f, srv, dns, &egressClock{t: time.Now()}, nil)
	ctx := context.Background()
	if _, err := c.ApplyPanelEgress(ctx, PanelEgressScope{Domains: []string{"example.com", "example.org"}, CIDRs: []string{"198.51.100.0/24"}}); err != nil {
		t.Fatal(err)
	}
	if got := policyCIDRs(t, f); len(got) != 3 {
		t.Fatalf("before revoke %v", got)
	}
	// Revoked: example.org and the CIDR leave the policy on this push, well inside
	// the retention window.
	if _, err := c.ApplyPanelEgress(ctx, PanelEgressScope{Domains: []string{"example.com"}}); err != nil {
		t.Fatal(err)
	}
	if got := policyCIDRs(t, f); !slices.Equal(got, []string{"93.184.215.14/32"}) {
		t.Fatalf("after revoke %v", got)
	}
	// All tasks finished.
	if _, err := c.ApplyPanelEgress(ctx, PanelEgressScope{}); err != nil {
		t.Fatal(err)
	}
	if got := policyCIDRs(t, f); len(got) != 0 {
		t.Fatalf("no tasks still allows %v", got)
	}
}

func TestPanelEgressRetentionWindow(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	dns := newFakeDNS(map[string][]string{"cdn.example": {"203.0.113.1"}})
	clk := &egressClock{t: time.Unix(1_700_000_000, 0)}
	c := newTestPanelEgress(t, f, srv, dns, clk, func(cfg *PanelEgressConfig) {
		cfg.Refresh, cfg.Retention = time.Minute, 10*time.Minute
	})
	ctx := context.Background()
	if _, err := c.ApplyPanelEgress(ctx, PanelEgressScope{Domains: []string{"cdn.example"}}); err != nil {
		t.Fatal(err)
	}
	// DNS rotates: both addresses stay allowed while the old one is in the window.
	dns.set("cdn.example", "203.0.113.2")
	clk.advance(time.Minute)
	if err := c.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := policyCIDRs(t, f); !slices.Equal(got, []string{"203.0.113.1/32", "203.0.113.2/32"}) {
		t.Fatalf("after rotation %v", got)
	}
	// 203.0.113.1 was last seen at t0; at t0+10m it is still inside the window.
	clk.advance(9 * time.Minute)
	if err := c.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := policyCIDRs(t, f); len(got) != 2 {
		t.Fatalf("expired too early: %v", got)
	}
	clk.advance(time.Minute + time.Second)
	if err := c.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := policyCIDRs(t, f); !slices.Equal(got, []string{"203.0.113.2/32"}) {
		t.Fatalf("after expiry %v", got)
	}
}

func TestPanelEgressResolverFailureKeepsLastKnown(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	dns := newFakeDNS(map[string][]string{"example.com": {"93.184.215.14"}})
	clk := &egressClock{t: time.Unix(1_700_000_000, 0)}
	c := newTestPanelEgress(t, f, srv, dns, clk, func(cfg *PanelEgressConfig) {
		cfg.Refresh, cfg.Retention = time.Minute, 30*time.Minute
	})
	ctx := context.Background()
	if _, err := c.ApplyPanelEgress(ctx, PanelEgressScope{Domains: []string{"example.com"}}); err != nil {
		t.Fatal(err)
	}
	dns.setFail("example.com", true)
	clk.advance(5 * time.Minute)
	if err := c.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := policyCIDRs(t, f); !slices.Equal(got, []string{"93.184.215.14/32"}) {
		t.Fatalf("resolver failure dropped last-known address: %v", got)
	}
	st := c.PanelEgressStatus()
	if st.State != PanelEgressEnforced || len(st.ResolveErrors) != 1 || !strings.Contains(st.ResolveErrors[0], "SERVFAIL") {
		t.Fatalf("status %+v", st)
	}
	// Still failing after the retention window: fail closed.
	clk.advance(30 * time.Minute)
	if err := c.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := policyCIDRs(t, f); len(got) != 0 {
		t.Fatalf("stale address kept forever: %v", got)
	}
	// Recovery.
	dns.setFail("example.com", false)
	if err := c.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := policyCIDRs(t, f); len(got) != 1 || len(c.PanelEgressStatus().ResolveErrors) != 0 {
		t.Fatalf("after recovery %v %+v", got, c.PanelEgressStatus())
	}
}

func TestPanelEgressNoPushKeepsExistingPolicy(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	// A policy left by a previous controller instance.
	f.objs["networkpolicies"]["rel-artex-panel-egress-scope"] = map[string]any{
		"metadata": map[string]any{"name": "rel-artex-panel-egress-scope"},
		"spec":     map[string]any{"egress": []any{map[string]any{"to": []any{map[string]any{"ipBlock": map[string]any{"cidr": "203.0.113.9/32"}}}}}},
	}
	c := newTestPanelEgress(t, f, srv, newFakeDNS(map[string][]string{}), &egressClock{t: time.Now()}, nil)
	if n, err := c.Recover(context.Background()); n != 1 || err != nil {
		t.Fatalf("recover = %d, %v", n, err)
	}
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ops := f.opsSnapshot(); len(ops) != 0 {
		t.Fatalf("controller touched the policy before any push: %v", ops)
	}
	if st := c.PanelEgressStatus(); st.State != PanelEgressWaiting {
		t.Fatalf("state %q", st.State)
	}
}

func TestPanelEgressWriteFailureReportsError(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	dns := newFakeDNS(map[string][]string{"example.com": {"93.184.215.14"}})
	c := newTestPanelEgress(t, f, srv, dns, &egressClock{t: time.Now()}, nil)
	f.token = "rotated" // API now rejects the controller
	st, err := c.ApplyPanelEgress(context.Background(), PanelEgressScope{Domains: []string{"example.com"}})
	if err == nil || st.State != PanelEgressError || st.LastError == "" {
		t.Fatalf("status %+v err %v", st, err)
	}
	if f.obj("networkpolicies", "rel-artex-panel-egress-scope") != nil {
		t.Fatal("policy written despite the error")
	}
	f.token = "test-sa-token"
	if err := os.WriteFile(c.kube.cfg.TokenPath, []byte("test-sa-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Same scope, previous write failed: the retry writes it.
	st, err = c.ApplyPanelEgress(context.Background(), PanelEgressScope{Domains: []string{"example.com"}})
	if err != nil || st.State != PanelEgressEnforced || st.LastError != "" {
		t.Fatalf("after recovery %+v %v", st, err)
	}
	if got := policyCIDRs(t, f); len(got) != 1 {
		t.Fatalf("policy %v", got)
	}
}

func TestPanelEgressRecreatesDeletedPolicy(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	dns := newFakeDNS(map[string][]string{"example.com": {"93.184.215.14"}})
	clk := &egressClock{t: time.Unix(1_700_000_000, 0)}
	c := newTestPanelEgress(t, f, srv, dns, clk, nil)
	if _, err := c.ApplyPanelEgress(context.Background(), PanelEgressScope{Domains: []string{"example.com"}}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	delete(f.objs["networkpolicies"], "rel-artex-panel-egress-scope")
	f.mu.Unlock()
	clk.advance(5*time.Minute + time.Second)
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := policyCIDRs(t, f); len(got) != 1 {
		t.Fatalf("policy not re-created: %v", got)
	}
}

func TestPanelEgressTruncatesResolvedAddressesFirst(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	answers := map[string][]string{}
	var hosts []string
	for i := 1; i <= 5; i++ {
		h := fmt.Sprintf("h%d.example", i)
		hosts = append(hosts, h)
		answers[h] = []string{fmt.Sprintf("203.0.113.%d", i)}
	}
	c := newTestPanelEgress(t, f, srv, newFakeDNS(answers), &egressClock{t: time.Now()}, func(cfg *PanelEgressConfig) { cfg.MaxIPBlocks = 3 })
	st, err := c.ApplyPanelEgress(context.Background(), PanelEgressScope{Hostnames: hosts, CIDRs: []string{"198.51.100.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := policyCIDRs(t, f); !slices.Equal(got, []string{"198.51.100.0/24", "203.0.113.1/32", "203.0.113.2/32"}) || !st.Truncated {
		t.Fatalf("truncated policy %v %+v", got, st)
	}
}

func TestPanelEgressConfigValidation(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	base := func() PanelEgressConfig {
		return PanelEgressConfig{
			Kube:          KubeConfig{APIServer: srv.URL, TokenPath: "/dev/null", Namespace: f.ns},
			PolicyName:    "p",
			PanelSelector: map[string]string{"a": "b"},
		}
	}
	for name, mut := range map[string]func(*PanelEgressConfig){
		"no policy":        func(c *PanelEgressConfig) { c.PolicyName = "" },
		"bad policy":       func(c *PanelEgressConfig) { c.PolicyName = "Bad_Name" },
		"no selector":      func(c *PanelEgressConfig) { c.PanelSelector = nil },
		"bad extra cidr":   func(c *PanelEgressConfig) { c.ExtraCIDRs = []string{"x"} },
		"ip as extra host": func(c *PanelEgressConfig) { c.ExtraHosts = []string{"1.2.3.4"} },
		"bad extra host":   func(c *PanelEgressConfig) { c.ExtraHosts = []string{"a b"} },
		"bad denied":       func(c *PanelEgressConfig) { c.DeniedCIDRs = []string{"10/8"} },
		"short retention":  func(c *PanelEgressConfig) { c.Refresh, c.Retention = time.Hour, time.Minute },
	} {
		cfg := base()
		mut(&cfg)
		if _, err := NewPanelEgressController(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c, err := NewPanelEgressController(base())
	if err != nil {
		t.Fatal(err)
	}
	if c.cfg.Refresh != time.Minute || c.cfg.Retention != time.Hour || c.cfg.MaxIPBlocks != 4000 || len(c.denied) != len(DefaultProxyDeniedCIDRs) {
		t.Errorf("defaults %+v", c.cfg)
	}

	t.Setenv("ARTEX_KUBE_NAMESPACE", "ns1")
	t.Setenv("ARTEX_PANEL_EGRESS_POLICY", "rel-artex-panel-egress-scope")
	t.Setenv("ARTEX_PANEL_EGRESS_SELECTOR", "app.kubernetes.io/component=panel,app.kubernetes.io/instance=rel")
	t.Setenv("ARTEX_PANEL_EGRESS_LABELS", "x=y")
	t.Setenv("ARTEX_PANEL_EGRESS_EXTRA_HOSTS", "hooks.slack.com, mcp.example")
	t.Setenv("ARTEX_PANEL_EGRESS_EXTRA_CIDRS", "10.9.0.0/16")
	t.Setenv("ARTEX_PANEL_EGRESS_DENIED_CIDRS", "10.0.0.0/8")
	t.Setenv("ARTEX_PANEL_EGRESS_REFRESH", "30s")
	t.Setenv("ARTEX_PANEL_EGRESS_RETENTION", "2h")
	t.Setenv("ARTEX_PANEL_EGRESS_MAX_IP_BLOCKS", "100")
	cfg, err := PanelEgressConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Kube.Namespace != "ns1" || cfg.PanelSelector["app.kubernetes.io/instance"] != "rel" || len(cfg.PanelSelector) != 2 ||
		!slices.Equal(cfg.ExtraHosts, []string{"hooks.slack.com", "mcp.example"}) || cfg.Refresh != 30*time.Second ||
		cfg.Retention != 2*time.Hour || cfg.MaxIPBlocks != 100 || !slices.Equal(cfg.DeniedCIDRs, []string{"10.0.0.0/8"}) || cfg.PolicyLabels["x"] != "y" {
		t.Fatalf("from env %+v", cfg)
	}
	for k, v := range map[string]string{
		"ARTEX_PANEL_EGRESS_SELECTOR":      "novalue",
		"ARTEX_PANEL_EGRESS_REFRESH":       "-1s",
		"ARTEX_PANEL_EGRESS_RETENTION":     "soon",
		"ARTEX_PANEL_EGRESS_MAX_IP_BLOCKS": "0",
	} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, v)
			if _, err := PanelEgressConfigFromEnv(); err == nil {
				t.Errorf("%s=%s accepted", k, v)
			}
		})
	}
}

func TestPanelEgressRunnerEndpoint(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	dns := newFakeDNS(map[string][]string{"example.com": {"93.184.215.14"}})
	c := newTestPanelEgress(t, f, srv, dns, &egressClock{t: time.Now()}, nil)
	rs, err := NewRunnerServer("tok", "v", c)
	if err != nil {
		t.Fatal(err)
	}
	h := httptest.NewServer(rs.Handler())
	defer h.Close()
	ctx := context.Background()

	// Auth: a missing or wrong token never reaches the controller.
	for _, tok := range []string{"", "wrong"} {
		if _, err := NewClient(h.URL, tok).ApplyPanelEgress(ctx, PanelEgressScope{CIDRs: []string{"0.0.0.0/0"}}); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("token %q: %v", tok, err)
		}
		if _, err := NewClient(h.URL, tok).PanelEgressStatus(ctx); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("status with token %q: %v", tok, err)
		}
	}
	if f.obj("networkpolicies", "rel-artex-panel-egress-scope") != nil {
		t.Fatal("unauthenticated push wrote a policy")
	}

	cl := NewClient(h.URL, "tok")
	if st, err := cl.PanelEgressStatus(ctx); err != nil || st.State != PanelEgressWaiting {
		t.Fatalf("initial status %+v %v", st, err)
	}
	st, err := cl.ApplyPanelEgress(ctx, PanelEgressScope{Domains: []string{"example.com"}, Tasks: 1})
	if err != nil || st.State != PanelEgressEnforced || st.IPBlocks != 1 {
		t.Fatalf("apply %+v %v", st, err)
	}
	if got := policyCIDRs(t, f); !slices.Equal(got, []string{"93.184.215.14/32"}) {
		t.Fatalf("policy %v", got)
	}
	// Unknown fields are refused (a typo must not silently drop scope).
	req, _ := http.NewRequest(http.MethodPut, h.URL+"/v1/panel-egress", strings.NewReader(`{"domain":["x.example"]}`))
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field: %v %v", resp, err)
	}
	resp.Body.Close()
	// Exec and friends are refused by a policy-only runner.
	if _, err := cl.Exec(ctx, "1", ExecRequest{Argv: []string{"id"}}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("exec on panel-egress runner = %v", err)
	}
	if _, err := cl.Kill(ctx, "1"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("kill = %v", err)
	}
	if hl, err := cl.Health(ctx); err != nil || !hl.OK || hl.Workers != 0 {
		t.Fatalf("health %+v %v", hl, err)
	}
	// A write failure is reported, not hidden.
	f.token = "rotated"
	if _, err := cl.ApplyPanelEgress(ctx, PanelEgressScope{Domains: []string{"example.org"}}); err == nil || !IsUnavailable(err) {
		t.Fatalf("write failure = %v", err)
	}

	// The task runner (Kubernetes backend) does not serve the endpoint.
	f2, srv2 := newFakeKubeAPI(t)
	rs2, _ := NewRunnerServer("tok", "v", newTestKubeBackend(t, f2, srv2))
	h2 := httptest.NewServer(rs2.Handler())
	defer h2.Close()
	if _, err := NewClient(h2.URL, "tok").ApplyPanelEgress(ctx, PanelEgressScope{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("task runner panel-egress = %v", err)
	}
}
