package server

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

type fakePanelEgressClient struct {
	mu     sync.Mutex
	pushes []sandbox.PanelEgressScope
	err    error
}

func (f *fakePanelEgressClient) ApplyPanelEgress(_ context.Context, s sandbox.PanelEgressScope) (sandbox.PanelEgressStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pushes = append(f.pushes, s)
	if f.err != nil {
		return sandbox.PanelEgressStatus{State: sandbox.PanelEgressError}, f.err
	}
	return sandbox.PanelEgressStatus{State: sandbox.PanelEgressEnforced, Policy: "p", Tasks: s.Tasks, Hosts: len(s.Domains) + len(s.Hostnames) + len(s.ServiceHosts), IPBlocks: len(s.CIDRs)}, nil
}

func (f *fakePanelEgressClient) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.pushes)
}

func (f *fakePanelEgressClient) last() sandbox.PanelEgressScope {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pushes[len(f.pushes)-1]
}

func TestURLHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://api.anthropic.com":            "api.anthropic.com",
		"https://Gateway.Example:8443/v1/x":    "gateway.example",
		"gateway.example:8080":                 "gateway.example",
		"socks5://proxy.corp.example:1080":     "proxy.corp.example",
		"http://10.0.0.5:11434":                "",
		"http://[2001:db8::1]/v1":              "",
		"":                                     "",
		"   ":                                  "",
		"http://user:pw@llm.example/anthropic": "llm.example",
	} {
		if got := urlHost(in); got != want {
			t.Errorf("urlHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPanelEgressEnvHosts(t *testing.T) {
	for _, k := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "ARTEX_LLM_BASE_URL", "ARTEX_LLM_PROXY"} {
		t.Setenv(k, "")
	}
	if h := PanelEgressEnvHosts(); len(h) != 0 {
		t.Fatalf("no keys: %v", h)
	}
	t.Setenv("ANTHROPIC_API_KEY", "x")
	t.Setenv("OPENAI_API_KEY", "y")
	t.Setenv("ARTEX_LLM_BASE_URL", "https://llm-gw.example/v1")
	t.Setenv("ARTEX_LLM_PROXY", "http://10.1.1.1:3128") // IP literal: needs extraCIDRs
	got := PanelEgressEnvHosts()
	if !slices.Equal(got, []string{"api.anthropic.com", "api.openai.com", "llm-gw.example"}) {
		t.Fatalf("hosts %v", got)
	}
}

func newTestPanelEgressSync(c PanelEgressClient, hosts ...string) *panelEgress {
	var s Server
	WithPanelEgress(c, hosts)(&s)
	return s.panelEgress
}

func TestPanelEgressSyncPushesOnlyChanges(t *testing.T) {
	fc := &fakePanelEgressClient{}
	p := newTestPanelEgressSync(fc, "api.anthropic.com")
	if st := p.snapshot(); st.State != "pending" {
		t.Fatalf("initial %+v", st)
	}
	ctx := context.Background()
	p.ensure(ctx)
	if fc.count() != 1 || p.snapshot().State != sandbox.PanelEgressEnforced {
		t.Fatalf("first ensure: %d pushes, %+v", fc.count(), p.snapshot())
	}
	if got := fc.last().ServiceHosts; !slices.Equal(got, []string{"api.anthropic.com"}) {
		t.Fatalf("service hosts %v", got)
	}
	// No database: no task scope at all.
	if l := fc.last(); len(l.Domains)+len(l.CIDRs)+len(l.Hostnames) != 0 || l.Tasks != 0 {
		t.Fatalf("scope without DB %+v", l)
	}
	// Unchanged scope: ensure does not push again; the periodic sync does.
	p.ensure(ctx)
	p.ensure(ctx)
	if fc.count() != 1 {
		t.Fatalf("unchanged scope pushed %d times", fc.count())
	}
	if err := p.sync(ctx, true); err != nil || fc.count() != 2 {
		t.Fatalf("forced sync: %v, %d", err, fc.count())
	}

	// Controller down: state error, and the next turn retries.
	fc.mu.Lock()
	fc.err = fmt.Errorf("%w: connection refused", sandbox.ErrRunnerUnavailable)
	fc.mu.Unlock()
	if err := p.sync(ctx, true); err == nil {
		t.Fatal("push error swallowed")
	}
	st := p.snapshot()
	if st.State != "error" || !strings.Contains(st.LastError, "connection refused") {
		t.Fatalf("after failure %+v", st)
	}
	fc.mu.Lock()
	fc.err = nil
	fc.mu.Unlock()
	n := fc.count()
	p.ensure(ctx) // within the retry delay: no push
	if fc.count() != n {
		t.Fatal("turn retried a failed push immediately")
	}
	p.now = func() time.Time { return time.Now().Add(panelEgressRetryAfter + time.Second) }
	p.ensure(ctx)
	if fc.count() != n+1 || p.snapshot().State != sandbox.PanelEgressEnforced || p.snapshot().LastError != "" {
		t.Fatalf("retry after failure: %d pushes, %+v", fc.count()-n, p.snapshot())
	}

	var nilP *panelEgress
	nilP.ensure(ctx) // Docker deployments and required mode: no-op
}

func TestPanelEgressRunLoop(t *testing.T) {
	fc := &fakePanelEgressClient{}
	p := newTestPanelEgressSync(fc)
	p.interval = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for fc.count() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if fc.count() < 3 {
		t.Fatalf("periodic pushes %d", fc.count())
	}
}

func TestStartPanelEgressOnlyInOffMode(t *testing.T) {
	fc := &fakePanelEgressClient{}
	s := &Server{engine: &Engine{}, sandboxMode: sandbox.ModeRequired}
	WithPanelEgress(fc, nil)(s)
	s.startPanelEgress(context.Background(), t.TempDir())
	if s.panelEgress != nil || s.engine.panelEgress != nil {
		t.Fatal("panel egress active in required mode")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s = &Server{engine: &Engine{}, sandboxMode: sandbox.ModeOff}
	WithPanelEgress(fc, nil)(s)
	s.startPanelEgress(ctx, t.TempDir())
	if s.panelEgress == nil || s.engine.panelEgress != s.panelEgress {
		t.Fatal("panel egress not wired in off mode")
	}
	// The engine's per-turn hook pushes in off mode.
	n := fc.count()
	s.engine.sandboxMode = sandbox.ModeOff
	s.engine.panelEgress.lastHash = ""
	_ = s.engine.withTaskSandbox(context.Background(), "1")
	if fc.count() <= n {
		t.Fatal("withTaskSandbox did not sync in off mode")
	}

	// Without the option nothing is wired (Docker deployments).
	s = &Server{engine: &Engine{}, sandboxMode: sandbox.ModeOff}
	WithPanelEgress(nil, nil)(s)
	s.startPanelEgress(ctx, t.TempDir())
	if s.panelEgress != nil || s.engine.panelEgress != nil {
		t.Fatal("nil client enabled panel egress")
	}
}

func TestRunnerTokenIsScrubbed(t *testing.T) {
	if !slices.Contains(secretEnv, sandbox.EnvRunnerToken) {
		t.Fatal("ARTEX_RUNNER_TOKEN must be scrubbed: in off mode it authorises scope pushes")
	}
}

// TestPanelEgressScopeFromDB checks the union against PostgreSQL: only
// operator-approved scope of live tasks, the known hosts under it, and LLM hosts.
func TestPanelEgressScopeFromDB(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	sfx := fmt.Sprintf("%d", time.Now().UnixNano())
	as := pg.Assets()

	mk := func(name string) *db.Task {
		tk, err := pg.CreateTaskWithOptions(name+"-"+sfx, "goal", db.TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteTask(tk.ID) })
		return tk
	}
	live, live2, done := mk("pe-live"), mk("pe-live2"), mk("pe-done")

	approved := "pe-" + sfx + ".example"
	approved2 := "pe2-" + sfx + ".example"
	agentDom := "pe-agent-" + sfx + ".example"
	doneDom := "pe-done-" + sfx + ".example"
	mustScope := func(tid int64, kind, val string) db.TaskScope {
		ts, err := as.AddOperatorScope(tid, kind, val, "test")
		if err != nil {
			t.Fatalf("AddOperatorScope %s %s: %v", kind, val, err)
		}
		return ts
	}
	mustScope(live.ID, "root_domain", approved)
	// Unique per run: the shared test database may hold other live tasks scoped
	// to the TEST-NET ranges.
	n0 := time.Now().UnixNano()
	uniqCIDR := fmt.Sprintf("198.18.%d.%d/32", n0%250, (n0/250)%250)
	mustScope(live.ID, "cidr", uniqCIDR)
	mustScope(live2.ID, "root_domain", approved2)
	mustScope(live2.ID, "root_domain", approved) // overlap: deduplicated
	mustScope(done.ID, "root_domain", doneDom)
	mustScope(done.ID, "ip", "203.0.113.77")
	if _, err := as.AddAgentScope(live.ID, "root_domain", agentDom, "agent", "agent"); err != nil {
		t.Fatal(err)
	}
	if err := as.AddAutoScope(live.ID, "ip", "", "", "192.0.2.55"); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetStatus(done.ID, "done"); err != nil {
		t.Fatal(err)
	}
	// Discovered hosts: one under the approved domain, one under an unapproved one.
	for _, h := range []string{"www." + approved, "deep.api." + approved, "x." + agentDom} {
		if _, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: h, TaskID: live.ID}); err != nil {
			t.Fatalf("UpsertSubdomain %s: %v", h, err)
		}
	}
	profile := "pe-profile-" + sfx
	if _, err := pg.Exec(`INSERT INTO llm_profiles (name, format, base_url, proxy, model) VALUES ($1,'openai','https://gw-`+sfx+`.example/v1','socks5://px-`+sfx+`.example:1080','m')`, profile); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_profiles WHERE name=$1`, profile) })

	scope, err := buildPanelEgressScope(pg, t.TempDir(), []string{"api.anthropic.com"})
	if err != nil {
		t.Fatal(err)
	}
	has := func(list []string, v string) bool { return slices.Contains(list, v) }
	for _, d := range []string{approved, approved2} {
		if !has(scope.Domains, d) {
			t.Errorf("approved domain %s missing: %v", d, scope.Domains)
		}
	}
	n := 0
	for _, d := range scope.Domains {
		if d == approved {
			n++
		}
	}
	if n != 1 {
		t.Errorf("overlapping scope not deduplicated: %v", scope.Domains)
	}
	for _, bad := range []string{agentDom, doneDom} {
		if has(scope.Domains, bad) {
			t.Errorf("%s in the union (agent-added or finished task)", bad)
		}
	}
	if !has(scope.CIDRs, uniqCIDR) {
		t.Errorf("approved CIDR missing: %v", scope.CIDRs)
	}
	for _, c := range scope.CIDRs {
		if strings.HasPrefix(c, "203.0.113.77") || strings.HasPrefix(c, "192.0.2.55") {
			t.Errorf("CIDR %s from a finished task or auto scope", c)
		}
	}
	for _, h := range []string{"www." + approved, "deep.api." + approved} {
		if !has(scope.Hostnames, h) {
			t.Errorf("known host %s missing: %v", h, scope.Hostnames)
		}
	}
	if has(scope.Hostnames, "x."+agentDom) {
		t.Error("host under an unapproved domain listed")
	}
	for _, h := range []string{"api.anthropic.com", "gw-" + sfx + ".example", "px-" + sfx + ".example"} {
		if !has(scope.ServiceHosts, h) {
			t.Errorf("service host %s missing: %v", h, scope.ServiceHosts)
		}
	}
	if scope.Tasks < 2 {
		t.Errorf("tasks = %d", scope.Tasks)
	}

	// Revoke: the scope row goes, and the next push no longer carries it.
	rows, err := as.ListTaskScope(live.ID)
	if err != nil {
		t.Fatal(err)
	}
	var cidrRow int64
	for _, r := range rows {
		if r.Kind == "cidr" && strings.HasPrefix(r.Net, uniqCIDR) {
			cidrRow = r.ID
		}
	}
	if ok, err := as.DeleteTaskScope(live.ID, cidrRow); err != nil || !ok {
		t.Fatalf("DeleteTaskScope: %v %v", ok, err)
	}
	fc := &fakePanelEgressClient{}
	p := newTestPanelEgressSync(fc)
	p.pg, p.dataDir = pg, t.TempDir()
	if err := p.sync(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if has(fc.last().CIDRs, uniqCIDR) {
		t.Error("revoked CIDR still pushed")
	}
	// The task finishing removes its domain too (approved2 belongs to live2 only).
	if err := pg.SetStatus(live2.ID, "failed"); err != nil {
		t.Fatal(err)
	}
	p.ensure(context.Background())
	if has(fc.last().Domains, approved2) || !has(fc.last().Domains, approved) {
		t.Errorf("after live2 failed: %v", fc.last().Domains)
	}
}
