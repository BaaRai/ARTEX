package server

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/ratecap"
	"github.com/Autumn-27/artex/sandbox"
)

// TestBrowserProxyRefusesCappedRunWithCaptureOff checks residual B: with sandbox
// required and traffic capture off, the policy-only browser proxy dials direct
// with no rate limiter, so a capped run's browser leg would be unpaced. The
// browser is refused for a capped run (its caps resolved from the task row, and
// for a retest from its source task), while an uncapped run still starts.
func TestBrowserProxyRefusesCappedRunWithCaptureOff(t *testing.T) {
	prevExec := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prevExec) })
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})

	g := newGateServer(t)
	if _, err := g.m.SetTrafficEnabled(false); err != nil {
		t.Fatalf("SetTrafficEnabled(false): %v", err)
	}
	if g.m.TrafficEnabled() {
		t.Fatal("precondition: capture should be off")
	}

	// A capped run with capture off: refuse (also covers capture switched off
	// after the task was created, which is what SetTrafficEnabled(false) does).
	rate := &ratecap.RateCap{RunRPS: 5, RunBurst: 10, MaxWait: time.Second}
	capped := g.newTask(t, db.TaskCreateOptions{RateCap: rate})
	if bp, err := g.s.browserProxyForTask(capped.ID); err == nil {
		if bp != nil {
			_ = bp.Close()
		}
		t.Fatal("capped run + capture off: browser must be refused")
	}

	// An uncapped run with capture off still starts (policy-only), as today.
	plain := g.newTask(t, db.TaskCreateOptions{})
	bp, err := g.s.browserProxyForTask(plain.ID)
	if err != nil || bp == nil {
		t.Fatalf("uncapped run + capture off: want policy-only proxy, got (%v, %v)", bp, err)
	}
	_ = bp.Close()

	// A retest of a capped task is refused too (caps via its source task).
	tid, err := strconv.ParseInt(capped.ID, 10, 64)
	if err != nil {
		t.Fatalf("task id: %v", err)
	}
	fid, err := g.m.pg.AddFinding(tid, 0, "retest-browser", "v", "high", "s", "e", "w", nil)
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	_, conv, _, err := g.m.pg.CreateFindingRetest(context.Background(), fid, "browser retest")
	if err != nil || conv == nil {
		t.Fatalf("CreateFindingRetest: %v", err)
	}
	if bp, err := g.s.browserProxyForTask("retest-" + strconv.FormatInt(conv.ID, 10)); err == nil {
		if bp != nil {
			_ = bp.Close()
		}
		t.Fatal("retest of a capped task + capture off: browser must be refused")
	}
}

// TestBrowserProxyBuiltUnderCaptureOnStaysCappedAfterToggle confirms the
// assumption behind the start-only capture check: a browser proxy built while
// capture was on binds its recorder at construction, so it stays capped (the cap
// runs on the recording leg) even after capture is toggled off. That is why the
// check belongs at proxy start, not in the shared dial, which would cut a
// still-capped browser.
// TestBrowserProxyBuiltUnderCaptureOnStaysCappedAfterToggle checks the server
// layer of the "capture off does not un-cap a browser built under capture on"
// guarantee: a proxy built while capture was on keeps its recorder (bound at
// construction), and the resolver that recorder enforces through still returns
// the task's cap after capture is toggled off, so the recording leg still builds
// an enforcing run-cap enforcer for the task. That the enforcer actually refuses
// a request over the rate with a 429 is proven at the unit level in
// traffic/run_cap_test.go (TestRunEnforcerRateRefusal / TestRunEnforcerFromResolverAndCache);
// a live request cannot be driven through this browser proxy in a unit test
// because its enforce step needs an upstream route for the task, and
// browserTaskPinDial refuses the loopback targets a test upstream would use.
// A recorder is required, so this runs with newGateServerWithProxy.
func TestBrowserProxyBuiltUnderCaptureOnStaysCappedAfterToggle(t *testing.T) {
	prevExec := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prevExec) })
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})

	g := newGateServerWithProxy(t, "127.0.0.1:0")
	if g.m.Traffic() == nil {
		t.Fatal("proxy harness did not start a recording proxy; the cap resolver is not wired")
	}
	if !g.m.TrafficEnabled() {
		if _, err := g.m.SetTrafficEnabled(true); err != nil {
			t.Fatalf("enable capture: %v", err)
		}
	}
	rate := &ratecap.RateCap{RunRPS: 5, RunBurst: 10, MaxWait: time.Second}
	capped := g.newTask(t, db.TaskCreateOptions{RateCap: rate})

	bp, err := g.s.browserProxyForTask(capped.ID)
	if err != nil || bp == nil {
		t.Fatalf("capture-on capped browser: (%v, %v)", bp, err)
	}
	defer bp.Close()
	if !bp.Recording() {
		t.Fatal("a capture-on browser must record, so the cap applies on the recording leg")
	}

	// Toggle capture off. The proxy keeps its recorder (bound at construction),
	// and the resolver the recorder enforces through (SetRunCapResolver installed
	// m.runCaps) still returns the task's cap, so the recording leg still caps.
	if _, err := g.m.SetTrafficEnabled(false); err != nil {
		t.Fatalf("disable capture: %v", err)
	}
	if !bp.Recording() {
		t.Fatal("a capture-on browser lost its recorder after capture was toggled off; the cap would no longer apply")
	}
	rc, _, known := g.m.runCaps(capped.ID)
	if !known {
		t.Fatal("after the toggle the recorder's resolver no longer knows the task; the recording leg would not cap it")
	}
	if rc.Off() || rc.RunRPS != 5 {
		t.Fatalf("after the toggle the resolver dropped the task's cap: off=%v rc=%+v", rc.Off(), rc)
	}
}

// TestTaskSandboxRunInfoCarriesCaps checks the central caps load: every builder
// of the sandbox run info reads the task's caps from its row, so a server-layer
// path that is not the main agent path (verify-replay, the health probe, the
// clean-room replay, the fingerprint, and the retest via its source task) still
// renders a capped egress proxy. Red before the central load, which left every
// path but withTaskSandbox with nil caps.
func TestTaskSandboxRunInfoCarriesCaps(t *testing.T) {
	g := newGateServer(t)
	rate := &ratecap.RateCap{RunRPS: 5, RunBurst: 10, MaxWait: time.Second}
	mut := &ratecap.MutationCap{Window: time.Minute, Max: 5, Pause: time.Minute}
	task := g.newTask(t, db.TaskCreateOptions{RateCap: rate, MutationCap: mut})

	info, err := taskSandboxRunInfoChecked(g.m.pg, g.m.dir, task.ID)
	if err != nil {
		t.Fatalf("taskSandboxRunInfoChecked: %v", err)
	}
	if info.RateCap == nil || info.RateCap.RunRPS != 5 {
		t.Fatalf("central load did not set the rate cap: %+v", info.RateCap)
	}
	if info.MutationCap == nil || info.MutationCap.Max != 5 {
		t.Fatalf("central load did not set the mutation cap: %+v", info.MutationCap)
	}

	// An uncapped task keeps nil caps, so its behavior does not change.
	plain := g.newTask(t, db.TaskCreateOptions{})
	pinfo, err := taskSandboxRunInfoChecked(g.m.pg, g.m.dir, plain.ID)
	if err != nil {
		t.Fatalf("taskSandboxRunInfoChecked (uncapped): %v", err)
	}
	if pinfo.RateCap != nil || pinfo.MutationCap != nil {
		t.Fatalf("uncapped task got caps: rate=%+v mutation=%+v", pinfo.RateCap, pinfo.MutationCap)
	}

	// A deleted (absent) source task fails closed: the checked builder returns an
	// error rather than render an uncapped proxy, so a retest or replay of a
	// deleted source refuses instead of running uncapped (residual A).
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatalf("task id: %v", err)
	}
	if err := g.m.pg.DeleteTask(tid); err != nil {
		t.Fatalf("DeleteTask: %v", err)
	}
	if _, err := taskSandboxRunInfoChecked(g.m.pg, g.m.dir, task.ID); err == nil {
		t.Fatal("deleted source task did not fail closed: builder returned no error")
	}
}

// TestRunCapsRetestUsesStoredSourceCaps checks the recording leg: a retest runs
// under a "retest-<conv>" traffic id that is not a known task, so runCaps reads
// its caps from the in-memory entry stored at retest setup. A present entry
// resolves to the source caps; an absent one is unknown (not uncapped), so a
// recording-leg read never falls back to no caps on a transient error.
func TestRunCapsRetestUsesStoredSourceCaps(t *testing.T) {
	// A bare Manager exercises the recording-leg resolver without a database: the
	// retest branch reads only the in-memory store, so this runs locally.
	m := &Manager{}

	// Before setup there is no entry: unknown, not uncapped.
	if _, _, ok := m.runCaps("retest-4242"); ok {
		t.Fatal("a retest with no stored caps resolved as known")
	}

	rate := &ratecap.RateCap{RunRPS: 7, RunBurst: 14, MaxWait: time.Second}
	m.setRetestCaps("retest-4242", *rate, ratecap.MutationCap{})
	rc, _, ok := m.runCaps("retest-4242")
	if !ok || rc.RunRPS != 7 {
		t.Fatalf("stored retest caps not resolved: ok=%v rc=%+v", ok, rc)
	}

	// A retest of an uncapped source is known and off, not unknown.
	m.setRetestCaps("retest-4243", ratecap.RateCap{}, ratecap.MutationCap{})
	if rc, mc, ok := m.runCaps("retest-4243"); !ok || !rc.Off() || !mc.Off() {
		t.Fatalf("uncapped retest source: ok=%v rc=%+v mc=%+v", ok, rc, mc)
	}

	// Clearing the entry (retest ended) returns it to unknown.
	m.clearRetestCaps("retest-4242")
	if _, _, ok := m.runCaps("retest-4242"); ok {
		t.Fatal("cleared retest still resolved as known")
	}
}

// TestRetestRecordingLegCapsEveryTurn drives the retest recording-leg cap path
// at the place it now runs: applyRetestTrafficCaps, called from conversations.go
// where the "retest-<conv>" traffic id is set, on every turn and in every
// sandbox mode. It resolves the source task's caps and holds them under the
// retest id for the recording leg's runCaps. The entry is NOT cleared at turn
// end: a lingering shared browser can send its first recording-leg request after
// the turn, and the entry must still be there for the recorder to build a capping
// enforcer, or that request runs uncapped. A source task that cannot be read ends
// the turn with an error rather than running the retest uncapped. No ModeRequired
// here: the cap path is mode-independent, which is the point.
func TestRetestRecordingLegCapsEveryTurn(t *testing.T) {
	g := newGateServer(t)

	rate := &ratecap.RateCap{RunRPS: 9, RunBurst: 18, MaxWait: time.Second}
	task := g.newTask(t, db.TaskCreateOptions{RateCap: rate})
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatalf("task id: %v", err)
	}
	fid, err := g.m.pg.AddFinding(tid, 0, "retest-cap", "test vulnerability", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	retest, conv, _, err := g.m.pg.CreateFindingRetest(context.Background(), fid, "cap retest")
	if err != nil || retest == nil || conv == nil {
		t.Fatalf("CreateFindingRetest: retest=%v conv=%v err=%v", retest, conv, err)
	}
	retestID := "retest-" + strconv.FormatInt(conv.ID, 10)

	// Two turns: each resolves and holds the caps. The entry persists across and
	// after turns, so a request that arrives only after a turn ends (a lingering
	// browser's timer) still resolves to the source caps and is capped.
	for turn := 1; turn <= 2; turn++ {
		if err := g.m.applyRetestTrafficCaps(context.Background(), retestID); err != nil {
			t.Fatalf("turn %d applyRetestTrafficCaps: %v", turn, err)
		}
		rc, _, ok := g.m.runCaps(retestID)
		if !ok || rc.RunRPS != 9 {
			t.Fatalf("turn %d: recording leg did not inherit source caps: ok=%v rc=%+v", turn, ok, rc)
		}
	}

	// After the turns have ended the entry is still present (never cleared at turn
	// end), so a post-turn recording-leg request is still capped.
	if rc, _, ok := g.m.runCaps(retestID); !ok || rc.RunRPS != 9 {
		t.Fatalf("post-turn: retest caps dropped, a lingering browser would run uncapped: ok=%v rc=%+v", ok, rc)
	}

	// A capped task whose row is gone cannot have its caps read at setup, so the
	// cap path ends the turn with an error rather than run uncapped. This is the
	// reachable fail-closed: resolveRunCaps reads the task directly and
	// TaskCapsContext returns db.ErrTaskNotFound for the absent row. (runCaps is a
	// separate in-memory hot path over the live task struct and is not the read
	// under test here.)
	if err := g.m.pg.DeleteTask(tid); err != nil {
		t.Fatalf("DeleteTask: %v", err)
	}
	if err := g.m.applyRetestTrafficCaps(context.Background(), task.ID); err == nil {
		t.Fatal("deleted capped task: no error from the cap path; the run would proceed uncapped")
	}

	// A later turn whose source task was deleted fails the turn closed, not run
	// uncapped. The live finding's task_id is nulled (ON DELETE SET NULL), but the
	// retest snapshot still records the source task, so resolveRunCaps tells this
	// from a retest that never had a source and returns errRetestSourceTaskGone.
	// The already-stored entry is not cleared (applyRetestTrafficCaps only stores),
	// so a request still in flight stays capped while the turn is failed.
	err = g.m.applyRetestTrafficCaps(context.Background(), retestID)
	if err == nil {
		t.Fatal("retest whose source task was deleted: no error; the recording leg would run uncapped")
	}
	if !errors.Is(err, errRetestSourceTaskGone) {
		t.Fatalf("retest deleted source: err = %v, want errRetestSourceTaskGone", err)
	}
	if rc, _, ok := g.m.runCaps(retestID); !ok || rc.RunRPS != 9 {
		t.Fatalf("retest deleted source: the stored entry was dropped: ok=%v rc=%+v", ok, rc)
	}
}

// TestLiveSandboxRunInfoAttachesReloadCallbacks guards the regression where the
// server-layer egress paths that reuse a long-lived policy (verify-replay in
// finding_poc.go, the health probe in target_health_probe.go, and the clean-room
// replay in clean_room_replay.go) were switched to the bare checked builder and
// lost their live-reload callbacks, so a scope or block change made after the
// policy was built was never picked up. Those paths now build their run info with
// taskSandboxRunInfoLiveContext, which must attach all four callbacks and read the
// scope live rather than return the build-time snapshot.
func TestLiveSandboxRunInfoAttachesReloadCallbacks(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatalf("task id: %v", err)
	}

	info, err := taskSandboxRunInfoLiveContext(context.Background(), g.m.pg, g.m.dir, task.ID)
	if err != nil {
		t.Fatalf("taskSandboxRunInfoLiveContext: %v", err)
	}
	if info.RefreshScope == nil || info.ResolveDeny == nil || info.NetworkAccessRules == nil || info.PinPathGrants == nil {
		t.Fatalf("live builder left a reload callback nil: RefreshScope=%v ResolveDeny=%v NetworkAccessRules=%v PinPathGrants=%v",
			info.RefreshScope != nil, info.ResolveDeny != nil, info.NetworkAccessRules != nil, info.PinPathGrants != nil)
	}

	// Scope read at build time, before any operator-approved row exists.
	if len(info.ScopeCIDRs) != 0 {
		t.Fatalf("precondition: task starts with no approved scope, got %v", info.ScopeCIDRs)
	}

	// Approve a scope row after the info was built. A live RefreshScope must see
	// it; the build-time snapshot would not.
	if _, err := g.m.pg.Exec(`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '198.51.100.7/32', 'manual', true)`, tid); err != nil {
		t.Fatalf("approve scope row: %v", err)
	}
	t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM task_scope WHERE task_id=$1`, tid) })

	_, cidrs, err := info.RefreshScope(context.Background())
	if err != nil {
		t.Fatalf("RefreshScope: %v", err)
	}
	found := false
	for _, c := range cidrs {
		if strings.Contains(c, "198.51.100.7") {
			found = true
		}
	}
	if !found {
		t.Fatalf("RefreshScope did not pick up the scope row added after build: %v", cidrs)
	}
}

// TestSwitchedPathPolicyHonorsMidRunBlock is the CTO's trial as a test: a policy
// built from the live builder honors an operator block added mid-run, without
// rebuilding the policy. The three paths 2611 switched to this builder
// (finding_poc.go verify-replay, target_health_probe.go, clean_room_replay.go)
// all construct their egress policy the same way: taskSandboxRunInfoLiveContext
// -> agent.WithSandboxRunInfo -> agent.SandboxEgressPolicy -> pol.Check/CheckURL.
// The reload lives in that builder+policy, so this trial covers the property for
// all three. Before the fix they used the bare checked builder, whose policy had
// no ResolveDeny callback and so never saw a block added after it was built.
func TestSwitchedPathPolicyHonorsMidRunBlock(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatalf("task id: %v", err)
	}
	const ip = "198.51.100.23"

	// Operator-approve the IP so it is in scope and the first Check allows it.
	if _, err := g.m.pg.Exec(`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', $2, 'manual', true)`, tid, ip+"/32"); err != nil {
		t.Fatalf("approve scope row: %v", err)
	}
	t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM task_scope WHERE task_id=$1`, tid) })

	info, err := taskSandboxRunInfoLiveContext(context.Background(), g.m.pg, g.m.dir, task.ID)
	if err != nil {
		t.Fatalf("taskSandboxRunInfoLiveContext: %v", err)
	}
	pctx := agent.WithSandboxRunInfo(context.Background(), info)
	pol := agent.SandboxEgressPolicy(pctx)
	if pol == nil {
		t.Fatal("no egress policy built from the live run info")
	}

	// In scope, before any block: allowed.
	if _, err := pol.Check(pctx, ip, 80, "http"); err != nil {
		t.Fatalf("in-scope IP denied before any block: %v", err)
	}

	// Operator adds a block mid-run. The SAME policy must now deny it, via the
	// ResolveDeny reload the live builder attached.
	rule, err := g.m.pg.CreateAssetInterceptRule("exact_ip", ip, "", true)
	if err != nil {
		t.Fatalf("create global block rule: %v", err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteAssetInterceptRule(rule.ID) })

	if _, err := pol.Check(pctx, ip, 80, "http"); err == nil {
		t.Fatal("operator block added mid-run was not honored: the policy still allows the IP")
	}
}

// TestCheckedSandboxRunInfoCancelledGivesErrorNoGrants pins the fail-closed
// behavior of the checked builder when the context is cancelled after the scope
// read: the caps go unread, so it must return an error and no grants rather than
// hand back scope with nil caps (which a caller could take as a capped-off run).
func TestCheckedSandboxRunInfoCancelledGivesErrorNoGrants(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatalf("task id: %v", err)
	}
	if _, err := g.m.pg.Exec(`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '198.51.100.9/32', 'manual', true)`, tid); err != nil {
		t.Fatalf("approve scope: %v", err)
	}
	t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM task_scope WHERE task_id=$1`, tid) })

	// Baseline: a live read returns the operator-approved grant.
	info, err := taskSandboxRunInfoCheckedContext(context.Background(), g.m.pg, g.m.dir, task.ID)
	if err != nil || len(info.ScopeCIDRs) == 0 {
		t.Fatalf("baseline checked read: err=%v cidrs=%v", err, info.ScopeCIDRs)
	}

	// Cancelled: error returned, grants cleared, no caps set.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cinfo, cerr := taskSandboxRunInfoCheckedContext(ctx, g.m.pg, g.m.dir, task.ID)
	if cerr == nil {
		t.Fatal("cancelled checked read returned no error; a caller could take it as a successful read")
	}
	if len(cinfo.ScopeDomains) != 0 || len(cinfo.ScopeCIDRs) != 0 {
		t.Fatalf("cancelled checked read kept grants: domains=%v cidrs=%v", cinfo.ScopeDomains, cinfo.ScopeCIDRs)
	}
	if cinfo.RateCap != nil || cinfo.MutationCap != nil {
		t.Fatalf("cancelled checked read set caps: rate=%+v mut=%+v", cinfo.RateCap, cinfo.MutationCap)
	}
}

// TestRetestFollowupTurnDeletedSourceAddsErrorActivity covers the gap the bot
// flagged: FailPendingRetestForConversation only seals a pending or running
// retest, so a follow-up turn on an already-finished retest whose source task
// was deleted must still surface a plain reason to the conversation (an error
// activity), not just a log line.
func TestRetestFollowupTurnDeletedSourceAddsErrorActivity(t *testing.T) {
	g := newGateServer(t)
	rate := &ratecap.RateCap{RunRPS: 9, RunBurst: 18, MaxWait: time.Second}
	task := g.newTask(t, db.TaskCreateOptions{RateCap: rate})
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatalf("task id: %v", err)
	}
	fid, err := g.m.pg.AddFinding(tid, 0, "retest-cap", "test vulnerability", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	retest, conv, _, err := g.m.pg.CreateFindingRetest(context.Background(), fid, "cap retest")
	if err != nil || retest == nil || conv == nil {
		t.Fatalf("CreateFindingRetest: retest=%v conv=%v err=%v", retest, conv, err)
	}
	// Finish the retest, so FailPendingRetestForConversation is a no-op and only
	// the error activity can carry the reason on the follow-up turn.
	if _, err := g.m.pg.Exec(`UPDATE finding_retests SET status='completed', finished_at=now() WHERE id=$1`, retest.ID); err != nil {
		t.Fatalf("finish retest: %v", err)
	}
	// Delete the source task: the caps read then fails with errRetestSourceTaskGone.
	if err := g.m.pg.DeleteTask(tid); err != nil {
		t.Fatalf("DeleteTask: %v", err)
	}

	ctx, cancel := context.WithCancelCause(context.Background())
	g.s.runConversationTurn(ctx, cancel, conv, "explain the result", g.s.convBusyKey(conv.ID))

	items, _, err := g.m.pg.ConvActivityList(conv.ID, 0, 100)
	if err != nil {
		t.Fatalf("ConvActivityList: %v", err)
	}
	gotErr := false
	for _, it := range items {
		if it.IsError {
			gotErr = true
		}
	}
	if !gotErr {
		t.Fatalf("follow-up turn on a finished retest with a deleted source added no error activity (%d activities)", len(items))
	}
	// The finished retest is not re-sealed by the no-op FailPending.
	r2, err := g.m.pg.FindingRetestForConversation(context.Background(), conv.ID)
	if err != nil || r2 == nil {
		t.Fatalf("reload retest: %v", err)
	}
	if r2.Status != "completed" {
		t.Fatalf("finished retest status changed to %q", r2.Status)
	}
}
