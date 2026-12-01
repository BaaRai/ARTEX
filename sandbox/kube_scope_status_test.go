package sandbox

import (
	"context"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"
)

// A task scaled to zero has no proxy pod to read its scope from: status reports
// the scope last applied to its proxy NetworkPolicy instead, marked as such, in
// the same runner and in a new one that recovers the task. Health and the
// summary count it as scaled to zero, not as an unhealthy task.
func TestKubeStatusScaledToZeroKeepsLastAppliedScope(t *testing.T) {
	f, srv, b, clk := newScaleBackend(t, func(c *KubeConfig) { c.IdleTimeout = 10 * time.Minute })
	ctx := context.Background()
	req := execReq("true")
	req.ScopeDomains = []string{"app.example.net", "api.example.com"}
	req.ScopeCIDRs = []string{"203.0.113.0/24"}
	if _, err := b.Exec(ctx, "scoped", req); err != nil {
		t.Fatal(err)
	}
	mustExec(t, b, "open")
	h := kubeTaskHash("scoped")
	f.mu.Lock()
	ann := f.objs["networkpolicies"]["artex-p-"+h]["metadata"].(map[string]any)["annotations"].(map[string]any)
	gotD, gotC := ann[AnnotationScopeDomains], ann[AnnotationScopeCIDRs]
	f.mu.Unlock()
	if gotD != `["app.example.net","api.example.com"]` || gotC != `["203.0.113.0/24"]` {
		t.Fatalf("proxy policy annotations = %v %v", gotD, gotC)
	}

	check := func(t *testing.T, res TasksResponse, wantSource string) {
		t.Helper()
		ts := findTask(t, res, "scoped")
		if !reflect.DeepEqual(ts.ScopeDomains, req.ScopeDomains) || !reflect.DeepEqual(ts.ScopeCIDRs, req.ScopeCIDRs) || ts.ScopeSource != wantSource || !ts.ScopeKnown {
			t.Fatalf("scope = %v %v from %q, want %v %v from %q", ts.ScopeDomains, ts.ScopeCIDRs, ts.ScopeSource, req.ScopeDomains, req.ScopeCIDRs, wantSource)
		}
	}
	res, _ := b.Status(ctx)
	check(t, res, ScopeSourceLive)

	clk.Advance(10 * time.Minute)
	mustExec(t, b, "open")
	if n := b.reapIdle(ctx); n != 1 {
		t.Fatalf("reaped %d", n)
	}
	if w, p := hasPods(f, "scoped"); w || p {
		t.Fatal("scaled-to-zero task still has pods")
	}
	res, _ = b.Status(ctx)
	check(t, res, ScopeSourceLastApplied)
	if ts := findTask(t, res, "scoped"); TaskHealth(ts) != HealthScaledToZero {
		t.Fatalf("health of a scaled-to-zero task = %q", TaskHealth(ts))
	}
	if ts := findTask(t, res, "open"); TaskHealth(ts) != HealthHealthy || ts.ScopeSource != ScopeSourceLive || len(ts.ScopeDomains) != 0 {
		t.Fatalf("open task = %+v", ts)
	}
	wantSum := TaskSummary{Total: 2, Expected: 1, Healthy: 1, ScaledToZero: 1}
	if got := SummarizeTasks(res.Tasks); got != wantSum {
		t.Fatalf("summary = %+v, want %+v", got, wantSum)
	}

	// Over HTTP the runner fills health and the summary.
	rs, _ := NewRunnerServer("tok", "v", b)
	hs := httptest.NewServer(rs.Handler())
	defer hs.Close()
	wire, err := NewClient(hs.URL, "tok").Tasks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ts := findTask(t, wire, "scoped"); ts.Health != HealthScaledToZero || ts.ScopeSource != ScopeSourceLastApplied {
		t.Fatalf("wire task = %+v", ts)
	}
	if wire.Summary != wantSum {
		t.Fatalf("wire summary = %+v", wire.Summary)
	}

	// A new runner process recovers the scope from the policy annotations.
	fresh := newTestKubeBackendCfg(t, f, srv, func(c *KubeConfig) { c.IdleTimeout = 10 * time.Minute })
	fresh.now = clk.Now
	if _, err := fresh.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	res, _ = fresh.Status(ctx)
	check(t, res, ScopeSourceLastApplied)

	// A policy from an older runner (no annotations): the scope is unknown, which
	// is reported as such rather than as "all egress denied".
	f.mu.Lock()
	delete(ann, AnnotationScopeDomains)
	f.mu.Unlock()
	older := newTestKubeBackendCfg(t, f, srv, nil)
	if _, err := older.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	res, _ = older.Status(ctx)
	if ts := findTask(t, res, "scoped"); ts.ScopeSource != "" || ts.ScopeKnown || len(ts.ScopeDomains) != 0 {
		t.Fatalf("scope without annotations = %v from %q", ts.ScopeDomains, ts.ScopeSource)
	}

	// Resuming applies, and reports, the scope of the new command.
	req2 := execReq("true")
	req2.ScopeDomains = []string{"example.org"}
	if _, err := fresh.Exec(ctx, "scoped", req2); err != nil {
		t.Fatal(err)
	}
	res, _ = fresh.Status(ctx)
	if ts := findTask(t, res, "scoped"); !reflect.DeepEqual(ts.ScopeDomains, []string{"example.org"}) || ts.ScopeSource != ScopeSourceLive {
		t.Fatalf("after resume = %v from %q", ts.ScopeDomains, ts.ScopeSource)
	}
}

func TestTaskHealthAndSummary(t *testing.T) {
	ready := ComponentStatus{State: "Running", Ready: true}
	cases := []struct {
		ts   TaskStatus
		want string
	}{
		{TaskStatus{Worker: ready, Proxy: ready}, HealthHealthy},
		{TaskStatus{Worker: ready, Proxy: ready, ScalingState: ScaleStateActive}, HealthHealthy},
		{TaskStatus{Worker: ready, Proxy: ComponentStatus{State: StateMissing}, ScalingState: ScaleStateActive}, HealthDegraded},
		{TaskStatus{Worker: ComponentStatus{State: StateMissing}, Proxy: ComponentStatus{State: StateMissing}}, HealthDegraded},
		{TaskStatus{ScalingState: ScaleStateZero}, HealthScaledToZero},
		{TaskStatus{ScalingState: ScaleStateQueued}, HealthQueued},
		{TaskStatus{ScalingState: ScaleStateStarting}, HealthStarting},
	}
	var tasks []TaskStatus
	for _, c := range cases {
		if got := TaskHealth(c.ts); got != c.want {
			t.Errorf("TaskHealth(%+v) = %q, want %q", c.ts, got, c.want)
		}
		tasks = append(tasks, c.ts)
	}
	// A health set by the runner wins over the local classification.
	tasks = append(tasks, TaskStatus{Health: HealthScaledToZero, Worker: ready, Proxy: ready})
	want := TaskSummary{Total: 8, Expected: 4, Healthy: 2, Degraded: 2, Starting: 1, Queued: 1, ScaledToZero: 2}
	if got := SummarizeTasks(tasks); got != want {
		t.Fatalf("summary = %+v, want %+v", got, want)
	}
	if got := SummarizeTasks(nil); got != (TaskSummary{}) {
		t.Fatalf("empty summary = %+v", got)
	}
}
