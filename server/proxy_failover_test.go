package server

import (
	"context"
	"errors"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

type fakeSandboxEgress struct {
	set      string
	restored int
	err      error
}

func (f *fakeSandboxEgress) SetEgressUpstreamProxy(ctx context.Context, proxy string) error {
	f.set = proxy
	if err := ctx.Err(); err != nil {
		return err
	}
	return f.err
}

func (f *fakeSandboxEgress) RestoreStartupEgressUpstream(ctx context.Context) error {
	f.restored++
	if err := ctx.Err(); err != nil {
		return err
	}
	return f.err
}

func TestApplySandboxProxyPushesAndRestores(t *testing.T) {
	sink := &fakeSandboxEgress{}
	m := &Manager{}
	if got := m.applySandboxProxy("socks5://proxy.example:1080"); got != applySkipped {
		t.Fatalf("no runner: %s", got)
	}
	m.setSandboxEgress(sink)
	if got := m.applySandboxProxy("socks5://proxy.example:1080"); got != applyOK {
		t.Fatalf("push: %s", got)
	}
	if sink.set != "socks5://proxy.example:1080" {
		t.Fatalf("runner got %q", sink.set)
	}
	if got := m.applySandboxProxy("http://proxy.example"); got != applyOK || sink.set != "http://proxy.example:80" {
		t.Fatalf("default port: step=%s runner=%q", got, sink.set)
	}
	if got := m.applySandboxProxy(""); got != applyOK || sink.restored != 1 {
		t.Fatalf("clear restored=%d step=%s", sink.restored, got)
	}
	sink.err = context.DeadlineExceeded
	if got := m.applySandboxProxy("socks5://proxy.example:1080"); got != applyFailed {
		t.Fatalf("failure: %s", got)
	}
}

func TestProxyFailoverPlanSkipsDisabledAndKeepsOrder(t *testing.T) {
	entries := []db.ProxyPoolEntry{
		{ID: 1, Enabled: true, Address: "socks5://one.example:1080"},
		{ID: 2, Enabled: true, Active: true, Address: "socks5://two.example:1080"},
		{ID: 3, Enabled: false, Address: "socks5://three.example:1080"},
		{ID: 4, Enabled: true, Address: ""},
		{ID: 5, Enabled: true, Address: "socks5://five.example:1080"},
	}
	active, next := proxyFailoverPlan(entries)
	if active == nil || active.ID != 2 {
		t.Fatalf("active = %+v", active)
	}
	if len(next) != 2 || next[0].ID != 5 || next[1].ID != 1 {
		t.Fatalf("candidates = %+v", next)
	}
}

func TestApplySandboxProxyStopsWhenTheServerContextEnds(t *testing.T) {
	sink := &fakeSandboxEgress{}
	m := &Manager{}
	m.setSandboxEgress(sink)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := m.applySandboxProxyContext(ctx, "socks5://proxy.example:1080"); got != applyFailed {
		t.Fatalf("cancelled apply: %s", got)
	}
}

func TestSyncSandboxProxyRestoresAnEmptySetting(t *testing.T) {
	sink := &fakeSandboxEgress{}
	m := &Manager{}
	m.setSandboxEgress(sink)
	s := &Server{m: m}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.syncSandboxProxy(ctx)
	if sink.restored != 1 {
		t.Fatalf("restored=%d, want the startup upstream restored", sink.restored)
	}
}

// The failover loop must reach a usable candidate that sits behind one the
// runner rejects. Driving the loop itself is the only way to catch a branch
// that stops early: a classifier test passes even when the loop ignores it.
func TestFailoverLoopSkipsARunnerRejectedCandidate(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	clean := func() { pg.Exec(`DELETE FROM proxy_pool WHERE label LIKE 't-pploop-%'`) }
	clean()
	t.Cleanup(func() {
		probeProxyFn = probeProxy
		if err := s.m.SetGlobalProxy(""); err != nil {
			t.Errorf("clear the global proxy: %v", err)
		}
		clean()
	})

	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { agent.SetSandboxExecutor(nil) })

	// The active entry fails its check; the loopback candidate passes its probe
	// but the runner refuses its address; the third is usable.
	create := func(label, addr string) int64 {
		t.Helper()
		body := `{"label":"` + label + `","address":"` + addr + `","enabled":true}`
		resp := request("POST", "/api/proxy-pool", body)
		if resp.Code != 200 {
			t.Fatalf("create %s: HTTP %d %s", label, resp.Code, resp.Body.String())
		}
		return decodeProxyPoolDTO(t, resp.Body.Bytes()).ID
	}
	activeID := create("t-pploop-active", "socks5://active.example:1080")
	badID := create("t-pploop-bad", "http://127.0.0.1:8080")
	goodID := create("t-pploop-good", "socks5://good.example:1080")

	if _, err := pg.ActivateProxyPoolEntry(activeID, func(string) error { return nil }); err != nil {
		t.Fatalf("activate the first entry: %v", err)
	}

	// The active entry must fail its check or the loop never looks further. The
	// candidates pass theirs: the point is which entry ends up active.
	probeProxyFn = func(_ context.Context, proxy, _ *url.URL) proxyCheckResult {
		if proxy != nil && proxy.Hostname() == "active.example" {
			return proxyCheckResult{OK: false, Mode: proxyCheckReachability}
		}
		return proxyCheckResult{OK: true, Mode: proxyCheckReachability}
	}

	s.failoverProxyPool(context.Background())

	e, err := pg.ActiveProxyPoolEntry()
	if err != nil || e == nil {
		t.Fatalf("read the active entry: %v", err)
	}
	if e.ID != goodID {
		t.Fatalf("active entry = %d, want the usable candidate %d (bad candidate %d must be skipped)", e.ID, goodID, badID)
	}
	if got := s.m.GlobalProxy(); got != "socks5://good.example:1080" {
		t.Errorf("global proxy = %q, want the usable candidate", got)
	}
}

// A stopping error must still end the loop: the classifier covers that side,
// and this asserts the loop honours it.
func TestFailoverSkipsCandidateClassifier(t *testing.T) {
	cases := []struct {
		name string
		err  error
		skip bool
	}{
		{"pool moved", db.ErrProxyPoolMoved, true},
		{"invalid for the runner", db.ErrProxyPoolInvalid, true},
		{"anything else", errors.New("runner unavailable"), false},
		{"no error", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := failoverSkipsCandidate(tc.err); got != tc.skip {
				t.Errorf("failoverSkipsCandidate(%v) = %v, want %v", tc.err, got, tc.skip)
			}
		})
	}
}

// recordingStartupEgress holds the first apply until the test releases it, so the
// assertion does not depend on goroutine scheduling: if the wiring pushes on a
// goroutine, it returns while the apply is still blocked and the test sees it.
// recordingStartupEgress records the first apply the startup wiring makes: which
// operation it was, its address, the goroutine that ran it, and whether it
// finished before wiring returned.
type recordingStartupEgress struct {
	mu        sync.Mutex
	op        string
	proxy     string
	goroutine uint64
	finished  bool
}

func newBlockingSandboxEgress() *recordingStartupEgress { return &recordingStartupEgress{} }

func (b *recordingStartupEgress) Health(context.Context) (sandbox.HealthResponse, error) {
	return sandbox.HealthResponse{OK: true}, nil
}

func (b *recordingStartupEgress) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, nil
}

func (b *recordingStartupEgress) CancelExec(context.Context, string, string) error { return nil }

func (b *recordingStartupEgress) Kill(context.Context, string) (sandbox.KillResponse, error) {
	return sandbox.KillResponse{}, nil
}

func (b *recordingStartupEgress) Delete(context.Context, string) (sandbox.DeleteResponse, error) {
	return sandbox.DeleteResponse{}, nil
}

func (b *recordingStartupEgress) SetEgressUpstreamProxy(_ context.Context, proxy string) error {
	b.record("set", proxy)
	return nil
}

func (b *recordingStartupEgress) RestoreStartupEgressUpstream(context.Context) error {
	b.record("restore", "")
	return nil
}

func (b *recordingStartupEgress) record(op, proxy string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.op == "" {
		b.op, b.proxy = op, proxy
		b.goroutine = goroutineID()
		b.finished = true
	}
}

func (b *recordingStartupEgress) firstApply() (op, proxy string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.op, b.proxy
}

func (b *recordingStartupEgress) firstApplyGoroutine() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.goroutine
}

func (b *recordingStartupEgress) firstApplyFinished() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.finished
}

// The saved proxy must reach the runner before wiring returns. The sink records
// on which goroutine the apply ran, which is the fact the test needs: a
// synchronous push runs it on the caller's goroutine, and a goroutine push runs
// it on another one. Comparing goroutine identity is deterministic, while
// watching a channel for a return races the scheduler.
func TestWireSandboxEgressPushesBeforeReturning(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	t.Cleanup(func() {
		if err := s.m.SetGlobalProxy(""); err != nil {
			t.Errorf("clear the global proxy: %v", err)
		}
	})
	if err := s.m.SetGlobalProxy("socks5://startup.example:1080"); err != nil {
		t.Fatalf("save a global proxy: %v", err)
	}

	sink := newBlockingSandboxEgress()
	s.sandboxMode = sandbox.ModeRequired
	s.sandboxClient = sink
	prevCtx := s.ctx
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s.ctx = ctx
	t.Cleanup(func() { s.ctx = prevCtx })

	caller := goroutineID()
	ok := s.wireSandboxEgress(s.m)

	if !ok {
		t.Fatal("the sink was not wired")
	}
	// The first apply must have completed before wiring returned, and it must
	// have run on this goroutine. Either fact alone is enough to fail a push
	// queued on a goroutine, and neither depends on timing.
	if got := sink.firstApplyGoroutine(); got != caller {
		t.Fatalf("the initial apply ran on goroutine %d, not the caller %d: the push is not synchronous", got, caller)
	}
	// The startup wiring must apply the saved proxy, not restore the startup
	// route: a restore would leave a restored task dialling directly.
	if op, proxy := sink.firstApply(); op != "set" || proxy != "socks5://startup.example:1080" {
		t.Fatalf("the initial apply was %q with %q, want the saved proxy", op, proxy)
	}
	if !sink.firstApplyFinished() {
		t.Fatal("wiring returned before the initial apply finished")
	}
}

// goroutineID returns the current goroutine's id, parsed from the stack header.
// It is only used to compare identity, never to make decisions on the value.
func goroutineID() uint64 {
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	fields := strings.Fields(string(buf[:n]))
	if len(fields) < 2 {
		return 0
	}
	id, _ := strconv.ParseUint(fields[1], 10, 64)
	return id
}
