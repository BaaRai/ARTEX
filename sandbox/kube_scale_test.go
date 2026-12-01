package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeClock is the injectable clock of the scaling tests.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newScaleBackend(t *testing.T, mod func(*KubeConfig)) (*fakeKubeAPI, *httptest.Server, *KubernetesBackend, *fakeClock) {
	t.Helper()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackendCfg(t, f, srv, mod)
	clk := &fakeClock{t: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	b.now = clk.Now
	return f, srv, b, clk
}

// execGate blocks the execs whose argv carries a held word until released.
type execGate struct {
	mu    sync.Mutex
	holds map[string]*execHold
}

type execHold struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func newExecGate(f *fakeKubeAPI) *execGate {
	g := &execGate{holds: map[string]*execHold{}}
	f.execFn = func(_ string, argv []string) (string, string, int) {
		for _, a := range argv {
			g.mu.Lock()
			h := g.holds[a]
			g.mu.Unlock()
			if h != nil {
				h.once.Do(func() { close(h.started) })
				<-h.release
			}
		}
		return strings.Join(argv, " "), "", 0
	}
	return g
}

// run starts Exec(taskID, word) in the background, waits until the command is
// running in the worker, and returns a function that lets it finish and
// returns the Exec error.
func (g *execGate) run(t *testing.T, b *KubernetesBackend, taskID, word string) func() error {
	t.Helper()
	h := &execHold{started: make(chan struct{}), release: make(chan struct{})}
	g.mu.Lock()
	g.holds[word] = h
	g.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		_, err := b.Exec(context.Background(), taskID, execReq(word))
		done <- err
	}()
	select {
	case <-h.started:
	case err := <-done:
		t.Fatalf("exec %s on %s ended before running: %v", word, taskID, err)
	case <-time.After(10 * time.Second):
		t.Fatalf("exec %s on %s never started", word, taskID)
	}
	var once sync.Once
	finish := func() error {
		once.Do(func() { close(h.release) })
		select {
		case err := <-done:
			done <- err
			return err
		case <-time.After(10 * time.Second):
			t.Errorf("exec %s on %s never returned", word, taskID)
			return errors.New("timeout")
		}
	}
	t.Cleanup(func() { once.Do(func() { close(h.release) }) })
	return finish
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func mustExec(t *testing.T, b *KubernetesBackend, taskID string) {
	t.Helper()
	if _, err := b.Exec(context.Background(), taskID, execReq("true")); err != nil {
		t.Fatalf("exec %s: %v", taskID, err)
	}
}

// scaleStates maps task id to its scaling state as GET /v1/tasks reports it.
func scaleStates(t *testing.T, b *KubernetesBackend) map[string]string {
	t.Helper()
	res, err := b.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, ts := range res.Tasks {
		out[ts.TaskID] = ts.ScalingState
	}
	return out
}

func scaleEvents(b *KubernetesBackend) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []string{}
	for _, e := range b.events {
		out = append(out, e.Kind+"/"+e.Reason+"/"+e.TaskID)
	}
	return out
}

func scaleCounts(b *KubernetesBackend) (active, waiters, states int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.activeLocked(), len(b.waiters), len(b.scale)
}

func hasPods(f *fakeKubeAPI, taskID string) (worker, proxy bool) {
	h := kubeTaskHash(taskID)
	return f.obj("pods", "artex-w-"+h) != nil, f.obj("pods", "artex-p-"+h) != nil
}

func TestKubeIdleScaleToZeroAndResume(t *testing.T) {
	f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) { c.IdleTimeout = 10 * time.Minute })
	ctx := context.Background()
	h := kubeTaskHash("t1")
	mustExec(t, b, "t1")
	keep := filepath.Join(b.cfg.WorkspaceRoot, "t1", "keep.txt")
	if err := os.WriteFile(keep, []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}
	svcIP := dig(f.obj("services", "artex-p-"+h), "spec", "clusterIP")

	// Not idle long enough: nothing happens.
	clk.Advance(10*time.Minute - time.Second)
	if n := b.reapIdle(ctx); n != 0 {
		t.Fatalf("reaped %d before the idle timeout", n)
	}
	if w, p := hasPods(f, "t1"); !w || !p {
		t.Fatal("pods removed before the idle timeout")
	}

	clk.Advance(time.Second)
	if n := b.reapIdle(ctx); n != 1 {
		t.Fatalf("reaped %d at the idle timeout, want 1", n)
	}
	if w, p := hasPods(f, "t1"); w || p {
		t.Fatalf("pods survive scale-to-zero: worker=%v proxy=%v", w, p)
	}
	if f.obj("services", "artex-p-"+h) == nil || f.obj("networkpolicies", "artex-w-"+h) == nil || f.obj("networkpolicies", "artex-p-"+h) == nil {
		t.Fatal("scale-to-zero removed the Service or a NetworkPolicy")
	}
	if raw, err := os.ReadFile(keep); err != nil || string(raw) != "state" {
		t.Fatalf("workspace lost: %q %v", raw, err)
	}
	if b.WorkerCount() != 0 {
		t.Fatalf("WorkerCount = %d after scale-to-zero", b.WorkerCount())
	}
	if st := scaleStates(t, b)["t1"]; st != ScaleStateZero {
		t.Fatalf("state = %q", st)
	}
	// Nothing runs in a task without pods; a second reap is a no-op.
	if err := b.Kill(ctx, "t1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Kill on a scaled-to-zero task = %v", err)
	}
	if n := b.reapIdle(ctx); n != 0 {
		t.Fatalf("second reap = %d", n)
	}

	// The next exec scales it back up through the normal path.
	mark := len(f.opsSnapshot())
	execsBefore := len(f.execs)
	mustExec(t, b, "t1")
	ops := f.opsSnapshot()[mark:]
	want := []string{"update networkpolicies/artex-w-" + h, "update networkpolicies/artex-p-" + h, "create pods/artex-p-" + h, "create pods/artex-w-" + h}
	if !reflect.DeepEqual(ops, want) {
		t.Fatalf("resume ops = %v, want %v", ops, want)
	}
	// Both network probes ran again before the command.
	f.mu.Lock()
	resumed := f.execContainers[execsBefore:]
	f.mu.Unlock()
	if !reflect.DeepEqual(resumed, []string{kubeWorkerName, kubeProxyName, kubeWorkerName}) {
		t.Fatalf("resume execs ran in %v", resumed)
	}
	if got := dig(f.obj("services", "artex-p-"+h), "spec", "clusterIP"); got != svcIP {
		t.Fatalf("proxy ClusterIP changed across scale-to-zero: %v -> %v", svcIP, got)
	}
	env := envOf(dig(f.obj("pods", "artex-w-"+h), "spec", "containers", 0))
	if env["HTTP_PROXY"] != fmt.Sprintf("http://%v:%d", svcIP, DefaultProxyPort) {
		t.Fatalf("resumed worker proxy env = %q", env["HTTP_PROXY"])
	}
	if raw, err := os.ReadFile(keep); err != nil || string(raw) != "state" {
		t.Fatalf("workspace lost on resume: %q %v", raw, err)
	}
	if got, want := scaleEvents(b), []string{"scale_up/first_exec/t1", "scale_down/idle/t1", "scale_up/resume/t1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %v", got)
	}
	if st := scaleStates(t, b)["t1"]; st != ScaleStateActive || b.WorkerCount() != 1 {
		t.Fatalf("state after resume = %q, workers %d", st, b.WorkerCount())
	}
}

func TestKubeIdleTimeoutZeroDisablesReaper(t *testing.T) {
	f, _, b, clk := newScaleBackend(t, nil)
	mustExec(t, b, "t1")
	clk.Advance(1000 * time.Hour)
	if n := b.reapIdle(context.Background()); n != 0 {
		t.Fatalf("reaped %d with idle scale-down disabled", n)
	}
	if w, p := hasPods(f, "t1"); !w || !p {
		t.Fatal("pods removed with idle scale-down disabled")
	}
	// RunScaler has nothing to do and returns.
	done := make(chan struct{})
	go func() { b.RunScaler(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunScaler keeps running with idle scale-down disabled")
	}
	res, _ := b.Status(context.Background())
	if res.Tasks[0].IdleExpiresAt != "" || res.Scaling.IdleTimeoutSeconds != 0 {
		t.Fatalf("idle expiry reported while disabled: %+v", res.Tasks[0])
	}
}

func TestKubeRunScalerReapsAndStops(t *testing.T) {
	f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) { c.IdleTimeout = time.Second })
	mustExec(t, b, "t1")
	clk.Advance(time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { b.RunScaler(ctx); close(done) }()
	waitFor(t, "the reaper loop to scale t1 down", func() bool { w, p := hasPods(f, "t1"); return !w && !p })
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunScaler did not stop on context cancel")
	}
}

func TestKubeNoReapWithInFlightExec(t *testing.T) {
	f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) { c.IdleTimeout = time.Minute })
	g := newExecGate(f)
	finish := g.run(t, b, "t1", "long")
	clk.Advance(time.Hour)
	if n := b.reapIdle(context.Background()); n != 0 {
		t.Fatalf("reaped %d task(s) with a command running", n)
	}
	res, _ := b.Status(context.Background())
	if ts := res.Tasks[0]; ts.InFlight != 1 || ts.IdleExpiresAt != "" || ts.ScalingState != ScaleStateActive {
		t.Fatalf("running task status = %+v", ts)
	}
	if err := finish(); err != nil {
		t.Fatal(err)
	}
	// The idle timer starts when the command ends, not when it began.
	if n := b.reapIdle(context.Background()); n != 0 {
		t.Fatal("reaped right after a long command finished")
	}
	res, _ = b.Status(context.Background())
	if want := clk.Now().Add(time.Minute).Format(time.RFC3339); res.Tasks[0].IdleExpiresAt != want || res.Tasks[0].InFlight != 0 {
		t.Fatalf("idle expiry = %q, want %q (%+v)", res.Tasks[0].IdleExpiresAt, want, res.Tasks[0])
	}
	clk.Advance(time.Minute)
	if n := b.reapIdle(context.Background()); n != 1 {
		t.Fatalf("reaped %d after the timeout", n)
	}
}

// An exec that arrives while its task is being scaled down waits for the
// scale-down and then brings the task back: it never fails and never runs in a
// pod that is going away.
func TestKubeExecRacingScaleDown(t *testing.T) {
	f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) { c.IdleTimeout = time.Minute })
	mustExec(t, b, "t1")
	clk.Advance(2 * time.Minute)

	blocked, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	hook := func(method, kind, _ string) int {
		if method == http.MethodDelete && kind == "pods" {
			once.Do(func() { close(blocked) })
			<-release
		}
		return 0
	}
	f.hook.Store(&hook)
	reaped := make(chan int, 1)
	go func() { reaped <- b.reapIdle(context.Background()) }()
	<-blocked

	execErr := make(chan error, 1)
	go func() {
		_, err := b.Exec(context.Background(), "t1", execReq("echo", "mid-scale-down"))
		execErr <- err
	}()
	waitFor(t, "the exec to be counted in flight", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.scale["t1"].inflight == 1
	})
	select {
	case err := <-execErr:
		t.Fatalf("exec returned while the scale-down held the task: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if n := <-reaped; n != 1 {
		t.Fatalf("reaper scaled %d task(s) down", n)
	}
	if err := <-execErr; err != nil {
		t.Fatalf("exec racing a scale-down failed: %v", err)
	}
	if got := f.lastExec(); got[len(got)-1] != "mid-scale-down" {
		t.Fatalf("last exec = %v", got)
	}
	if got, want := scaleEvents(b), []string{"scale_up/first_exec/t1", "scale_down/idle/t1", "scale_up/resume/t1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %v", got)
	}
	if w, p := hasPods(f, "t1"); !w || !p {
		t.Fatal("task has no pods after the racing exec")
	}
}

// The other order: the exec is already counted when the reaper looks.
func TestKubeReaperSkipsTaskLockedByExec(t *testing.T) {
	f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) { c.IdleTimeout = time.Minute })
	mustExec(t, b, "t1")
	h := kubeTaskHash("t1")
	// Kill the worker so the next exec holds the task lock while recreating it.
	f.setPodPhase("artex-w-"+h, "Failed", false)
	blocked, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	hook := func(method, kind, name string) int {
		if method == http.MethodPost && kind == "pods" {
			once.Do(func() { close(blocked) })
			<-release
		}
		return 0
	}
	f.hook.Store(&hook)
	clk.Advance(time.Hour)
	execErr := make(chan error, 1)
	go func() {
		_, err := b.Exec(context.Background(), "t1", execReq("true"))
		execErr <- err
	}()
	<-blocked
	if n := b.reapIdle(context.Background()); n != 0 {
		t.Fatalf("reaper scaled down a task that is starting (%d)", n)
	}
	if st := scaleStates(t, b)["t1"]; st != ScaleStateStarting {
		t.Fatalf("state while starting = %q", st)
	}
	close(release)
	if err := <-execErr; err != nil {
		t.Fatal(err)
	}
	if got := scaleEvents(b); got[len(got)-1] != "scale_up/recreate/t1" {
		t.Fatalf("events = %v", got)
	}
	// A recreate is not a cold start.
	b.mu.Lock()
	n := len(b.coldStarts)
	b.mu.Unlock()
	if n != 1 {
		t.Fatalf("cold starts = %d, want 1 (first exec only)", n)
	}
}

func TestKubeMaxActiveEvictsLeastRecentlyUsed(t *testing.T) {
	f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) { c.MaxActive = 2 })
	for _, id := range []string{"a", "b"} {
		mustExec(t, b, id)
		clk.Advance(time.Second)
	}
	// a is the least recently used: c takes its slot.
	mustExec(t, b, "c")
	clk.Advance(time.Second)
	if got, want := scaleStates(t, b), map[string]string{"a": ScaleStateZero, "b": ScaleStateActive, "c": ScaleStateActive}; !reflect.DeepEqual(got, want) {
		t.Fatalf("states = %v", got)
	}
	if w, p := hasPods(f, "a"); w || p {
		t.Fatal("evicted task still has pods")
	}
	if f.obj("services", "artex-p-"+kubeTaskHash("a")) == nil || f.obj("networkpolicies", "artex-w-"+kubeTaskHash("a")) == nil {
		t.Fatal("eviction removed the Service or NetworkPolicy")
	}
	// Using b makes c the least recently used.
	mustExec(t, b, "b")
	clk.Advance(time.Second)
	mustExec(t, b, "a")
	if got, want := scaleStates(t, b), map[string]string{"a": ScaleStateActive, "b": ScaleStateActive, "c": ScaleStateZero}; !reflect.DeepEqual(got, want) {
		t.Fatalf("states after second eviction = %v", got)
	}
	want := []string{"scale_up/first_exec/a", "scale_up/first_exec/b", "scale_down/evicted/a", "scale_up/first_exec/c", "scale_down/evicted/c", "scale_up/resume/a"}
	if got := scaleEvents(b); !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %v", got)
	}
	if f.count("pods") != 4 {
		t.Fatalf("pods = %d, want 4 (two active tasks)", f.count("pods"))
	}
	res, _ := b.Status(context.Background())
	if s := res.Scaling; s.MaxActive != 2 || s.Active != 2 || s.ScaledToZero != 1 || s.Queued != 0 || s.Starting != 0 {
		t.Fatalf("scaling = %+v", s)
	}
}

func TestKubeMaxActiveZeroIsUnlimited(t *testing.T) {
	f, _, b, _ := newScaleBackend(t, nil)
	for i := range 6 {
		mustExec(t, b, fmt.Sprintf("t%d", i))
	}
	if f.count("pods") != 12 {
		t.Fatalf("pods = %d", f.count("pods"))
	}
	for _, e := range scaleEvents(b) {
		if !strings.HasPrefix(e, "scale_up/first_exec/") {
			t.Fatalf("unexpected event %s", e)
		}
	}
	res, _ := b.Status(context.Background())
	if s := res.Scaling; !s.Supported || s.MaxActive != 0 || s.Active != 6 {
		t.Fatalf("scaling = %+v", s)
	}
}

func TestKubeQueueWaitsForBusySlotFIFO(t *testing.T) {
	f, _, b, _ := newScaleBackend(t, func(c *KubeConfig) { c.MaxActive = 1; c.QueueTimeout = 30 * time.Second })
	g := newExecGate(f)
	finishA := g.run(t, b, "a", "hold-a")

	// b then c queue behind the busy slot, in that order.
	errs := map[string]chan error{"b": make(chan error, 1), "c": make(chan error, 1)}
	for i, id := range []string{"b", "c"} {
		go func() {
			_, err := b.Exec(context.Background(), id, execReq("true"))
			errs[id] <- err
		}()
		waitFor(t, id+" to queue", func() bool { _, w, _ := scaleCounts(b); return w == i+1 })
	}
	res, _ := b.Status(context.Background())
	if s := res.Scaling; s.Queued != 2 || s.Active != 1 {
		t.Fatalf("scaling while queued = %+v", s)
	}
	states := scaleStates(t, b)
	if states["b"] != ScaleStateQueued || states["c"] != ScaleStateQueued || states["a"] != ScaleStateActive {
		t.Fatalf("states = %v", states)
	}
	if qb := findTask(t, res, "b"); qb.Tracked || qb.Worker.State != StateMissing || qb.InFlight != 1 {
		t.Fatalf("queued task status = %+v", qb)
	}
	// Nothing was created for the queued tasks.
	if f.count("pods") != 2 || f.count("services") != 1 {
		t.Fatalf("queued tasks created objects: %d pods, %d services", f.count("pods"), f.count("services"))
	}
	select {
	case err := <-errs["b"]:
		t.Fatalf("queued exec returned early: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	if err := finishA(); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"b", "c"} {
		if err := <-errs[id]; err != nil {
			t.Fatalf("queued exec %s: %v", id, err)
		}
	}
	want := []string{"scale_up/first_exec/a", "scale_down/evicted/a", "scale_up/first_exec/b", "scale_down/evicted/b", "scale_up/first_exec/c"}
	if got := scaleEvents(b); !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %v (queue is not FIFO?)", got)
	}
	if a, w, _ := scaleCounts(b); a != 1 || w != 0 {
		t.Fatalf("active=%d waiters=%d after the queue drained", a, w)
	}
}

func TestKubeQueueTimeout(t *testing.T) {
	f, _, b, _ := newScaleBackend(t, func(c *KubeConfig) { c.MaxActive = 1; c.QueueTimeout = 150 * time.Millisecond })
	g := newExecGate(f)
	finishA := g.run(t, b, "a", "hold-a")

	start := time.Now()
	_, err := b.Exec(context.Background(), "b", execReq("true"))
	if !errors.Is(err, ErrCapacity) {
		t.Fatalf("exec at capacity = %v, want ErrCapacity", err)
	}
	if IsUnavailable(err) {
		t.Fatal("a capacity timeout must not read as an unavailable runner")
	}
	for _, part := range []string{"1 of 1 sandbox slots", "150ms", "ARTEX_KUBE_MAX_ACTIVE"} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("error %q does not mention %q", err, part)
		}
	}
	if d := time.Since(start); d < 150*time.Millisecond || d > 5*time.Second {
		t.Fatalf("queue wait took %s", d)
	}
	if a, w, n := scaleCounts(b); a != 1 || w != 0 || n != 1 {
		t.Fatalf("after timeout: active=%d waiters=%d states=%d", a, w, n)
	}
	if f.count("pods") != 2 || f.count("services") != 1 {
		t.Fatal("the timed-out task left objects behind")
	}

	// Over HTTP it is a 429 that the client maps back to ErrCapacity.
	rs, rerr := NewRunnerServer("tok", "v", b)
	if rerr != nil {
		t.Fatal(rerr)
	}
	hs := httptest.NewServer(rs.Handler())
	defer hs.Close()
	c := NewClient(hs.URL, "tok")
	_, err = c.Exec(context.Background(), "b", execReq("true"))
	if !errors.Is(err, ErrCapacity) || IsUnavailable(err) || !strings.Contains(err.Error(), "sandbox slots") {
		t.Fatalf("client exec at capacity = %v", err)
	}
	// The busy task is unaffected, and b gets in once a is idle.
	if err := finishA(); err != nil {
		t.Fatal(err)
	}
	mustExec(t, b, "b")
}

func TestKubeQueueHonoursContext(t *testing.T) {
	f, _, b, _ := newScaleBackend(t, func(c *KubeConfig) { c.MaxActive = 1; c.QueueTimeout = time.Minute })
	g := newExecGate(f)
	finishA := g.run(t, b, "a", "hold-a")

	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		_, err := b.Exec(ctx, "b", execReq("true"))
		errc <- err
	}()
	waitFor(t, "b to queue", func() bool { _, w, _ := scaleCounts(b); return w == 1 })
	cancel()
	select {
	case err := <-errc:
		if !errors.Is(err, context.Canceled) || errors.Is(err, ErrCapacity) {
			t.Fatalf("cancelled queued exec = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("queued exec ignored its context")
	}
	if a, w, n := scaleCounts(b); a != 1 || w != 0 || n != 1 {
		t.Fatalf("after cancel: active=%d waiters=%d states=%d", a, w, n)
	}
	// A cancelled head hands the queue on: c is served when a finishes.
	errC := make(chan error, 1)
	go func() {
		_, err := b.Exec(context.Background(), "c", execReq("true"))
		errC <- err
	}()
	waitFor(t, "c to queue", func() bool { _, w, _ := scaleCounts(b); return w == 1 })
	if err := finishA(); err != nil {
		t.Fatal(err)
	}
	if err := <-errC; err != nil {
		t.Fatal(err)
	}
}

func TestKubeDeleteDuringQueue(t *testing.T) {
	f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) { c.MaxActive = 1; c.QueueTimeout = time.Minute })
	g := newExecGate(f)
	ctx := context.Background()

	// old exists and was evicted; fresh was never created.
	mustExec(t, b, "old")
	clk.Advance(time.Second)
	finishA := g.run(t, b, "a", "hold-a")
	if st := scaleStates(t, b)["old"]; st != ScaleStateZero {
		t.Fatalf("old = %q", st)
	}
	errs := map[string]chan error{"old": make(chan error, 1), "fresh": make(chan error, 1)}
	for i, id := range []string{"old", "fresh"} {
		go func() {
			_, err := b.Exec(ctx, id, execReq("true"))
			errs[id] <- err
		}()
		waitFor(t, id+" to queue", func() bool { _, w, _ := scaleCounts(b); return w == i+1 })
	}

	// Deleting a queued task ends its wait at once and removes what it had.
	done := make(chan error, 1)
	go func() { done <- b.Delete(ctx, "old") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Delete(old) = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Delete blocked behind the queued exec")
	}
	if err := <-errs["old"]; !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "deleted") {
		t.Fatalf("queued exec of a deleted task = %v", err)
	}
	hOld := kubeTaskHash("old")
	if f.obj("services", "artex-p-"+hOld) != nil || f.obj("networkpolicies", "artex-w-"+hOld) != nil || f.obj("networkpolicies", "artex-p-"+hOld) != nil {
		t.Fatal("Delete left the Service or policies of a scaled-to-zero task")
	}

	// A task that never got pods: Delete reports not found, the exec still ends.
	if err := b.Delete(ctx, "fresh"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete(fresh) = %v", err)
	}
	if err := <-errs["fresh"]; !errors.Is(err, ErrNotFound) {
		t.Fatalf("queued exec of a deleted new task = %v", err)
	}
	if a, w, n := scaleCounts(b); a != 1 || w != 0 || n != 1 {
		t.Fatalf("after deletes: active=%d waiters=%d states=%d", a, w, n)
	}
	if err := finishA(); err != nil {
		t.Fatal(err)
	}
	// A new exec after the delete starts from scratch.
	mustExec(t, b, "old")
	if got := scaleEvents(b); got[len(got)-1] != "scale_up/first_exec/old" {
		t.Fatalf("events = %v", got)
	}
}

func TestKubeDeleteFreesSlotAndRecordsEvent(t *testing.T) {
	f, _, b, _ := newScaleBackend(t, func(c *KubeConfig) { c.MaxActive = 1; c.QueueTimeout = time.Minute })
	g := newExecGate(f)
	finishA := g.run(t, b, "a", "hold-a")
	errc := make(chan error, 1)
	go func() {
		_, err := b.Exec(context.Background(), "b", execReq("true"))
		errc <- err
	}()
	waitFor(t, "b to queue", func() bool { _, w, _ := scaleCounts(b); return w == 1 })
	// Deleting the busy task frees its slot for the queue.
	if err := b.Delete(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("queued exec after the slot was freed by Delete: %v", err)
	}
	_ = finishA()
	want := []string{"scale_up/first_exec/a", "scale_down/deleted/a", "scale_up/first_exec/b"}
	if got := scaleEvents(b); !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %v", got)
	}
	// Deleting a scaled-to-zero task records no scale-down: it had no pods.
	if _, ok := scaleStates(t, b)["a"]; ok {
		t.Fatal("deleted task still listed")
	}
}

func TestKubeFailedStartSlotAccounting(t *testing.T) {
	f, _, b, _ := newScaleBackend(t, func(c *KubeConfig) {
		c.MaxActive = 1
		c.IdleTimeout = time.Minute
		c.QueueTimeout = 100 * time.Millisecond
	})
	ctx := context.Background()

	// Nothing created (the policy write fails): the slot is free again.
	hook := func(method, kind, _ string) int {
		if method == http.MethodPost && kind == "networkpolicies" {
			return http.StatusInternalServerError
		}
		return 0
	}
	f.hook.Store(&hook)
	if _, err := b.Exec(ctx, "p", execReq("true")); err == nil {
		t.Fatal("exec succeeded without network policies")
	}
	f.hook.Store(nil)
	if a, w, n := scaleCounts(b); a != 0 || w != 0 || n != 0 {
		t.Fatalf("after a start that created nothing: active=%d waiters=%d states=%d", a, w, n)
	}

	// Pods created but never ready: they are deleted and the slot released at
	// once, so the next task gets it without waiting for the reaper.
	f.podMode["artex-w-"+kubeTaskHash("q")] = "pull-error"
	if _, err := b.Exec(ctx, "q", execReq("true")); err == nil {
		t.Fatal("exec succeeded with an unpullable image")
	}
	if a, _, _ := scaleCounts(b); a != 0 {
		t.Fatalf("active = %d after a failed start", a)
	}
	if w, p := hasPods(f, "q"); w || p {
		t.Fatal("failed start left pods behind")
	}
	// Its Service exists, so it is tracked as scaled to zero.
	if st := scaleStates(t, b)["q"]; st != ScaleStateZero {
		t.Fatalf("failed task state = %q", st)
	}
	want := []string{"scale_up_failed/first_exec/p", "scale_up_failed/first_exec/q"}
	if got := scaleEvents(b); !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %v", got)
	}
	mustExec(t, b, "ok")
	// Delete still removes what the failed start left (Service, policies).
	if err := b.Delete(ctx, "q"); err != nil {
		t.Fatalf("Delete of a failed start = %v", err)
	}
	if f.obj("services", "artex-p-"+kubeTaskHash("q")) != nil || f.obj("networkpolicies", "artex-w-"+kubeTaskHash("q")) != nil {
		t.Fatal("Delete left objects of a failed start")
	}
	// A retry after fixing the image resumes the task.
	delete(f.podMode, "artex-w-"+kubeTaskHash("q"))
	mustExec(t, b, "q")
}

// TestKubeFailedStartReleasesSlot covers each way a scale-up can fail after
// creating pods: the pods are deleted, the slot is free for a queued task, a
// scale_up_failed event carries the error and no cold-start sample is taken.
func TestKubeFailedStartReleasesSlot(t *testing.T) {
	cases := []struct {
		name  string
		setup func(f *fakeKubeAPI, b *KubernetesBackend)
		want  string
	}{
		{"pull error", func(f *fakeKubeAPI, _ *KubernetesBackend) {
			f.podMode["artex-w-"+kubeTaskHash("bad")] = "pull-error"
		}, "ImagePullBackOff"},
		{"never ready", func(f *fakeKubeAPI, _ *KubernetesBackend) {
			f.podMode["artex-p-"+kubeTaskHash("bad")] = "pending"
		}, "not ready"},
		{"network never ready", func(f *fakeKubeAPI, _ *KubernetesBackend) {
			bad := "artex-p-" + kubeTaskHash("bad")
			f.execFn = func(pod string, argv []string) (string, string, int) {
				if pod == bad && argv[0] == "getent" {
					return "", "", 2
				}
				return "", "", 0
			}
		}, "proxy to cluster DNS"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, _, b, _ := newScaleBackend(t, func(c *KubeConfig) {
				c.MaxActive = 1
				c.QueueTimeout = 30 * time.Second
				c.PodReadyTimeout = 700 * time.Millisecond
			})
			tc.setup(f, b)
			// The failing start holds its slot (it is creating its first pod)
			// until a second task has queued behind it.
			starting, queued := make(chan struct{}), make(chan struct{})
			var once sync.Once
			hook := func(method, kind, name string) int {
				if method == http.MethodPost && kind == "pods" && name == "" {
					once.Do(func() { close(starting); <-queued })
				}
				return 0
			}
			f.hook.Store(&hook)
			bad := make(chan error, 1)
			go func() { _, err := b.Exec(context.Background(), "bad", execReq("true")); bad <- err }()
			<-starting
			good := make(chan error, 1)
			go func() {
				_, err := b.Exec(context.Background(), "good", execReq("true"))
				good <- err
			}()
			waitFor(t, "good to queue", func() bool { _, w, _ := scaleCounts(b); return w == 1 })
			close(queued)
			if err := <-bad; err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("bad exec err = %v, want %q", err, tc.want)
			}
			select {
			case err := <-good:
				if err != nil {
					t.Fatalf("queued exec after a failed start: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("queued exec never got the slot of the failed start")
			}
			if w, p := hasPods(f, "bad"); w || p {
				t.Fatal("failed start left pods behind")
			}
			res, _ := b.Status(context.Background())
			var failed *ScaleEvent
			for i, ev := range res.Scaling.Events {
				if ev.Kind == ScaleKindUpFailed {
					failed = &res.Scaling.Events[i]
				}
			}
			if failed == nil || failed.TaskID != "bad" || failed.Reason != ScaleReasonFirstExec || !strings.Contains(failed.Error, tc.want) {
				t.Fatalf("scale_up_failed event = %+v (events %v)", failed, scaleEvents(b))
			}
			if res.Scaling.ColdStart.Count != 1 || res.Scaling.Totals.ScaleUpFailures != 1 || res.Scaling.Totals.ScaleUps != 1 {
				t.Fatalf("cold starts %d totals %+v", res.Scaling.ColdStart.Count, res.Scaling.Totals)
			}
			if a, w, _ := scaleCounts(b); a != 1 || w != 0 {
				t.Fatalf("active=%d waiters=%d", a, w)
			}
		})
	}
}

// TestKubeFailedStartCleanupFailureKeepsSlot: when the pods of a failed start
// cannot be deleted the slot stays taken (they still use the node) and the
// reaper removes them later.
func TestKubeFailedStartCleanupFailureKeepsSlot(t *testing.T) {
	f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) { c.MaxActive = 1; c.IdleTimeout = time.Minute })
	ctx := context.Background()
	f.podMode["artex-w-"+kubeTaskHash("bad")] = "pull-error"
	var failDel atomic.Bool
	failDel.Store(true)
	hook := func(method, kind, _ string) int {
		if method == http.MethodDelete && kind == "pods" && failDel.Load() {
			return http.StatusInternalServerError
		}
		return 0
	}
	f.hook.Store(&hook)
	if _, err := b.Exec(ctx, "bad", execReq("true")); err == nil {
		t.Fatal("exec succeeded with an unpullable image")
	}
	if a, _, _ := scaleCounts(b); a != 1 {
		t.Fatalf("active = %d while the failed pods could not be removed", a)
	}
	failDel.Store(false)
	clk.Advance(time.Minute)
	if n := b.reapIdle(ctx); n != 1 {
		t.Fatalf("reaped %d", n)
	}
	if a, _, n := scaleCounts(b); a != 0 || n != 0 || f.count("pods") != 0 {
		t.Fatalf("after reaping: active=%d states=%d pods=%d", a, n, f.count("pods"))
	}
	// Its Service and policies go too: the forgotten task could not delete them.
	hb := kubeTaskHash("bad")
	if f.obj("services", "artex-p-"+hb) != nil || f.obj("networkpolicies", "artex-w-"+hb) != nil || f.obj("networkpolicies", "artex-p-"+hb) != nil {
		t.Fatal("reaping a failed start left its Service or network policies")
	}
	if err := b.Delete(ctx, "bad"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete of a reaped failed start = %v", err)
	}
}

// TestKubeDeleteHoldsSlotUntilPodsGone: a queued scale-up must not start while
// the deleted task's pods still exist, or the cap is exceeded by one.
func TestKubeDeleteHoldsSlotUntilPodsGone(t *testing.T) {
	f, _, b, _ := newScaleBackend(t, func(c *KubeConfig) { c.MaxActive = 1; c.QueueTimeout = time.Minute })
	g := newExecGate(f)
	finishA := g.run(t, b, "a", "hold-a")
	// Pod deletions of a hang (the kubelet is slow to stop them) until released.
	release := make(chan struct{})
	ha := kubeTaskHash("a")
	var blocked atomic.Int32
	hook := func(method, kind, name string) int {
		if method == http.MethodDelete && kind == "pods" && strings.HasSuffix(name, ha) {
			blocked.Add(1)
			<-release
		}
		return 0
	}
	f.hook.Store(&hook)
	errc := make(chan error, 1)
	go func() { _, err := b.Exec(context.Background(), "b", execReq("true")); errc <- err }()
	waitFor(t, "b to queue", func() bool { _, w, _ := scaleCounts(b); return w == 1 })
	delErr := make(chan error, 1)
	go func() { delErr <- b.Delete(context.Background(), "a") }()
	waitFor(t, "delete to reach the pods", func() bool { return blocked.Load() > 0 })
	// While a's pods are going away the slot is still taken: b keeps waiting.
	time.Sleep(200 * time.Millisecond)
	if w, _ := hasPods(f, "b"); w {
		t.Fatal("queued task started while the deleted task's pods still exist")
	}
	if a, w, _ := scaleCounts(b); a != 1 || w != 1 {
		t.Fatalf("during delete: active=%d waiters=%d", a, w)
	}
	if res, _ := b.Status(context.Background()); res.Scaling.Active != 1 {
		t.Fatalf("status active = %d during delete", res.Scaling.Active)
	}
	close(release)
	if err := <-delErr; err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("queued exec after delete: %v", err)
	}
	_ = finishA()
	want := []string{"scale_up/first_exec/a", "scale_down/deleted/a", "scale_up/first_exec/b"}
	if got := scaleEvents(b); !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %v", got)
	}
	if a, w, _ := scaleCounts(b); a != 1 || w != 0 {
		t.Fatalf("after: active=%d waiters=%d", a, w)
	}
}

// TestKubeDeleteWaitsForTerminatingPods: with pods that take a while to
// terminate (as on a real kubelet), a queued scale-up starts only after the
// deleted task's pods have left the API.
func TestKubeDeleteWaitsForTerminatingPods(t *testing.T) {
	f, _, b, _ := newScaleBackend(t, func(c *KubeConfig) { c.MaxActive = 1; c.QueueTimeout = time.Minute })
	f.podTerminate.Store(int64(400 * time.Millisecond))
	g := newExecGate(f)
	finishA := g.run(t, b, "a", "hold-a")
	errc := make(chan error, 1)
	go func() { _, err := b.Exec(context.Background(), "b", execReq("true")); errc <- err }()
	waitFor(t, "b to queue", func() bool { _, w, _ := scaleCounts(b); return w == 1 })
	if err := b.Delete(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	if w, p := hasPods(f, "a"); w || p {
		t.Fatal("Delete returned while the pods were still terminating")
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	_ = finishA()
}

// TestKubeCapNeverExceededUnderChurn races execs, deletes and the reaper with a
// cap of 2 while sampling the live pod count from the fake API server: there are
// never more than MaxActive tasks with pods.
func TestKubeCapNeverExceededUnderChurn(t *testing.T) {
	const maxActive = 2
	f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) {
		c.MaxActive = maxActive
		c.IdleTimeout = time.Second
		c.QueueTimeout = 20 * time.Second
	})
	// Pods take a while to terminate, as on a real kubelet: the window the old
	// Delete released its slot in.
	f.podTerminate.Store(int64(5 * time.Millisecond))
	stop := make(chan struct{})
	var maxSeen atomic.Int32
	var sampler sync.WaitGroup
	sampler.Add(1)
	go func() {
		defer sampler.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			f.mu.Lock()
			tasks := map[string]bool{}
			for _, p := range f.objs["pods"] {
				if ann, ok := dig(p, "metadata", "annotations", AnnotationTaskID).(string); ok {
					tasks[ann] = true
				}
			}
			f.mu.Unlock()
			if n := int32(len(tasks)); n > maxSeen.Load() {
				maxSeen.Store(n)
			}
			time.Sleep(200 * time.Microsecond)
		}
	}()
	var wg sync.WaitGroup
	for w := range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 12 {
				id := fmt.Sprintf("c%d", (w+i)%5)
				switch i % 4 {
				case 3:
					_ = b.Delete(context.Background(), id)
				case 2:
					clk.Advance(2 * time.Second)
					b.reapIdle(context.Background())
				default:
					_, _ = b.Exec(context.Background(), id, execReq("true"))
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	sampler.Wait()
	if m := maxSeen.Load(); m > maxActive {
		t.Fatalf("saw %d tasks with pods at once, cap is %d", m, maxActive)
	}
	if a, w, _ := scaleCounts(b); w != 0 || a > maxActive {
		t.Fatalf("end: active=%d waiters=%d", a, w)
	}
	b.mu.Lock()
	d := b.draining
	b.mu.Unlock()
	if d != 0 {
		t.Fatalf("draining = %d after all deletes returned", d)
	}
}

func TestKubeRecoverSeedsScalingState(t *testing.T) {
	f, srv, b, clk := newScaleBackend(t, func(c *KubeConfig) { c.IdleTimeout = 10 * time.Minute })
	ctx := context.Background()
	mustExec(t, b, "live")
	mustExec(t, b, "zero")
	clk.Advance(9 * time.Minute)
	mustExec(t, b, "live")
	clk.Advance(time.Minute)
	if n := b.reapIdle(ctx); n != 1 {
		t.Fatalf("reaped %d", n)
	}

	// A new runner process, a day later.
	fresh := newTestKubeBackendCfg(t, f, srv, func(c *KubeConfig) { c.IdleTimeout = 10 * time.Minute })
	clk2 := &fakeClock{t: clk.Now().Add(24 * time.Hour)}
	fresh.now = clk2.Now
	n, err := fresh.Recover(ctx)
	if err != nil || n != 2 {
		t.Fatalf("Recover = %d, %v (a scaled-to-zero task is adopted from its Service)", n, err)
	}
	if fresh.WorkerCount() != 1 {
		t.Fatalf("WorkerCount = %d", fresh.WorkerCount())
	}
	res, _ := fresh.Status(ctx)
	live, zero := findTask(t, res, "live"), findTask(t, res, "zero")
	now := clk2.Now().Format(time.RFC3339)
	if live.ScalingState != ScaleStateActive || live.LastActivity != now || live.IdleExpiresAt != clk2.Now().Add(10*time.Minute).Format(time.RFC3339) {
		t.Fatalf("recovered live task = %+v", live)
	}
	if zero.ScalingState != ScaleStateZero || !zero.Tracked || zero.ProxyIP == "" || zero.LastActivity != now || zero.IdleExpiresAt != "" {
		t.Fatalf("recovered scaled-to-zero task = %+v", zero)
	}
	if s := res.Scaling; s.Active != 1 || s.ScaledToZero != 1 || len(s.Events) != 0 || s.ColdStart.Count != 0 {
		t.Fatalf("scaling after recover = %+v", s)
	}
	// Adopted tasks are not reaped on the first tick: their idle timer starts at Recover.
	if n := fresh.reapIdle(ctx); n != 0 {
		t.Fatalf("reaped %d right after Recover", n)
	}
	clk2.Advance(10 * time.Minute)
	if n := fresh.reapIdle(ctx); n != 1 {
		t.Fatalf("reaped %d after the idle timeout", n)
	}
	// The scaled-to-zero task resumes on its existing Service.
	mark := len(f.opsSnapshot())
	mustExec(t, fresh, "zero")
	for _, op := range f.opsSnapshot()[mark:] {
		if strings.Contains(op, "services/") {
			t.Fatalf("resume touched the Service: %s", op)
		}
	}
	if got := scaleEvents(fresh); !reflect.DeepEqual(got, []string{"scale_down/idle/live", "scale_up/resume/zero"}) {
		t.Fatalf("events = %v", got)
	}
	// And a scaled-to-zero task adopted from its Service can be deleted.
	if err := fresh.Delete(ctx, "live"); err != nil {
		t.Fatal(err)
	}
	h := kubeTaskHash("live")
	if f.obj("services", "artex-p-"+h) != nil || f.obj("networkpolicies", "artex-w-"+h) != nil {
		t.Fatal("Delete left objects of a task adopted without pods")
	}
}

func TestKubeRecoverIgnoresForeignServices(t *testing.T) {
	f, srv, _, _ := newScaleBackend(t, nil)
	svc := func(name, hash, task, ip string) {
		f.objs["services"][name] = map[string]any{
			"metadata": map[string]any{"name": name,
				"labels":      map[string]any{LabelManagedBy: ManagedByRunner, LabelComponent: ComponentProxy, LabelTaskHash: hash},
				"annotations": map[string]any{AnnotationTaskID: task}},
			"spec": map[string]any{"clusterIP": ip},
		}
	}
	svc("artex-p-forged", "0000000000000000", "victim", "10.43.0.50")
	svc("artex-p-bad", kubeTaskHash("../x"), "../x", "10.43.0.51")
	svc("artex-p-noip", kubeTaskHash("noip"), "noip", "None")
	svc("artex-p-"+kubeTaskHash("good"), kubeTaskHash("good"), "good", "10.43.0.52")
	fresh := newTestKubeBackend(t, f, srv)
	n, err := fresh.Recover(context.Background())
	if err != nil || n != 1 || fresh.tasks["good"] == nil || fresh.tasks["good"].proxyIP != "10.43.0.52" {
		t.Fatalf("Recover = %d, %v, tasks %v", n, err, fresh.tasks)
	}
}

func TestKubeScaleEventRingIsBounded(t *testing.T) {
	_, _, b, clk := newScaleBackend(t, nil)
	b.mu.Lock()
	for i := range 3*kubeScaleEventCap + 7 {
		clk.Advance(time.Second)
		b.recordEventLocked(ScaleEvent{Time: clk.Now().Format(time.RFC3339), TaskID: fmt.Sprintf("t%d", i), Kind: ScaleKindUp, Reason: ScaleReasonResume, DurationMS: int64(i)})
		b.recordEventLocked(ScaleEvent{TaskID: fmt.Sprintf("t%d", i), Kind: ScaleKindDown, Reason: ScaleReasonIdle})
	}
	events, cold := len(b.events), len(b.coldStarts)
	last, firstCold, lastCold := b.events[events-1], b.coldStarts[0], b.coldStarts[cold-1]
	st := b.scalingStatusLocked()
	b.mu.Unlock()
	total := 3*kubeScaleEventCap + 7
	if events != kubeScaleEventCap || cold != kubeColdStartCap {
		t.Fatalf("events=%d cold=%d, want %d and %d", events, cold, kubeScaleEventCap, kubeColdStartCap)
	}
	if last.TaskID != fmt.Sprintf("t%d", total-1) || last.Kind != ScaleKindDown {
		t.Fatalf("newest event dropped: %+v", last)
	}
	if lastCold != int64(total-1) || firstCold != int64(total-kubeColdStartCap) {
		t.Fatalf("cold-start window = %d..%d", firstCold, lastCold)
	}
	if len(st.Events) != kubeScaleEventCap || st.ColdStart.Count != kubeColdStartCap || len(st.ColdStart.SamplesMS) != kubeColdStartCap || st.ColdStart.LastMS != int64(total-1) {
		t.Fatalf("status history = %d events, cold %+v", len(st.Events), st.ColdStart)
	}
	// The status copy is detached from the ring.
	st.Events[0].TaskID = "mutated"
	st.ColdStart.SamplesMS[0] = -1
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.events[0].TaskID == "mutated" || b.coldStarts[0] == -1 {
		t.Fatal("status shares memory with the event ring")
	}
}

func TestKubePercentile(t *testing.T) {
	seq := make([]int64, 100)
	for i := range seq {
		seq[i] = int64(100 - i) // 100..1, unsorted
	}
	for _, tc := range []struct {
		in   []int64
		p    int
		want int64
	}{
		{nil, 50, 0},
		{[]int64{}, 95, 0},
		{[]int64{7}, 50, 7},
		{[]int64{7}, 95, 7},
		{[]int64{40, 10, 30, 20}, 50, 20},
		{[]int64{40, 10, 30, 20}, 95, 40},
		{[]int64{40, 10, 30, 20}, 100, 40},
		{[]int64{40, 10, 30, 20}, 1, 10},
		{seq, 50, 50},
		{seq, 95, 95},
		{seq, 99, 99},
		{[]int64{1, 1, 1, 1000}, 50, 1},
		{[]int64{1, 1, 1, 1000}, 95, 1000},
	} {
		if got := kubePercentile(tc.in, tc.p); got != tc.want {
			t.Errorf("p%d of %v = %d, want %d", tc.p, tc.in, got, tc.want)
		}
	}
	if seq[0] != 100 {
		t.Fatal("kubePercentile sorted its input in place")
	}
}

func TestKubeColdStartDurationsAndStats(t *testing.T) {
	f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) { c.IdleTimeout = time.Minute })
	// Every proxy DNS probe (the last step of a start) takes a scripted time.
	steps := []time.Duration{4 * time.Second, 2 * time.Second, 9 * time.Second}
	var i atomic.Int32
	f.execFn = func(_ string, argv []string) (string, string, int) {
		if argv[0] == "getent" {
			clk.Advance(steps[i.Add(1)-1])
		}
		return "", "", 0
	}
	ctx := context.Background()
	for range steps {
		mustExec(t, b, "t1")
		clk.Advance(time.Minute)
		if n := b.reapIdle(ctx); n != 1 {
			t.Fatalf("reaped %d", n)
		}
	}
	res, _ := b.Status(ctx)
	cs := res.Scaling.ColdStart
	if cs.Count != 3 || cs.LastMS != 9000 || cs.P50MS != 4000 || cs.P95MS != 9000 || !reflect.DeepEqual(cs.SamplesMS, []int64{4000, 2000, 9000}) {
		t.Fatalf("cold start stats = %+v", cs)
	}
	var ups, downs []ScaleEvent
	for _, e := range res.Scaling.Events {
		if e.Kind == ScaleKindUp {
			ups = append(ups, e)
		} else {
			downs = append(downs, e)
		}
	}
	if len(ups) != 3 || ups[0].Reason != ScaleReasonFirstExec || ups[1].Reason != ScaleReasonResume || ups[1].DurationMS != 2000 {
		t.Fatalf("scale-ups = %+v", ups)
	}
	for _, d := range downs {
		if d.DurationMS != 0 || d.Reason != ScaleReasonIdle {
			t.Fatalf("scale-down = %+v", d)
		}
		if _, err := time.Parse(time.RFC3339Nano, d.Time); err != nil {
			t.Fatalf("event time %q: %v", d.Time, err)
		}
	}
}

func TestKubeScalingConfigFromEnv(t *testing.T) {
	t.Setenv("ARTEX_KUBE_DATA_CLAIM", "data")
	cfg, err := KubeConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IdleTimeout != 0 || cfg.MaxActive != 0 || cfg.QueueTimeout != 0 || cfg.WorkerCPURequest != "" {
		t.Fatalf("unset scaling env is not the zero value: %+v", cfg)
	}
	t.Setenv("ARTEX_KUBE_IDLE_TIMEOUT", "15m")
	t.Setenv("ARTEX_KUBE_MAX_ACTIVE", "10")
	t.Setenv("ARTEX_KUBE_QUEUE_TIMEOUT", "90s")
	t.Setenv("ARTEX_KUBE_WORKER_CPU_REQUEST", "250m")
	t.Setenv("ARTEX_KUBE_WORKER_MEMORY_REQUEST", "512Mi")
	cfg, err = KubeConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IdleTimeout != 15*time.Minute || cfg.MaxActive != 10 || cfg.QueueTimeout != 90*time.Second || cfg.WorkerCPURequest != "250m" || cfg.WorkerMemoryRequest != "512Mi" {
		t.Fatalf("cfg = %+v", cfg)
	}
	// Explicit zero: disabled / unlimited.
	t.Run("zero", func(t *testing.T) {
		t.Setenv("ARTEX_KUBE_IDLE_TIMEOUT", "0")
		t.Setenv("ARTEX_KUBE_MAX_ACTIVE", "0")
		cfg, err := KubeConfigFromEnv()
		if err != nil || cfg.IdleTimeout != 0 || cfg.MaxActive != 0 {
			t.Fatalf("cfg = %+v, %v", cfg, err)
		}
	})
	for k, bad := range map[string][]string{
		"ARTEX_KUBE_IDLE_TIMEOUT":          {"-1s", "soon", "15"},
		"ARTEX_KUBE_MAX_ACTIVE":            {"-1", "1.5", "many"},
		"ARTEX_KUBE_QUEUE_TIMEOUT":         {"0", "-5s", "x"},
		"ARTEX_KUBE_WORKER_CPU_REQUEST":    {"lots", "-1", "100 m"},
		"ARTEX_KUBE_WORKER_MEMORY_REQUEST": {"128MB", "1Gi;rm"},
	} {
		for _, v := range bad {
			t.Run(k+"="+v, func(t *testing.T) {
				t.Setenv(k, v)
				if _, err := KubeConfigFromEnv(); err == nil || !strings.Contains(err.Error(), k) {
					t.Fatalf("%s=%q: err = %v", k, v, err)
				}
			})
		}
	}
}

func TestKubeScalingConfigValidationAndDefaults(t *testing.T) {
	base := KubeConfig{APIServer: "http://127.0.0.1:1", Namespace: "ns", DataClaim: "c", PodReadyTimeout: 40 * time.Second}
	b, err := NewKubernetesBackend(base)
	if err != nil {
		t.Fatal(err)
	}
	if b.cfg.QueueTimeout != 40*time.Second || b.cfg.WorkerCPURequest != "100m" || b.cfg.WorkerMemoryRequest != "128Mi" || b.cfg.IdleTimeout != 0 || b.cfg.MaxActive != 0 {
		t.Fatalf("defaults = %+v", b.cfg)
	}
	for name, mod := range map[string]func(*KubeConfig){
		"negative idle":        func(c *KubeConfig) { c.IdleTimeout = -time.Second },
		"negative max":         func(c *KubeConfig) { c.MaxActive = -1 },
		"negative queue":       func(c *KubeConfig) { c.QueueTimeout = -time.Second },
		"cpu request > limit":  func(c *KubeConfig) { c.WorkerCPURequest = "3" },
		"mem request > limit":  func(c *KubeConfig) { c.WorkerMemoryRequest = "4Gi" },
		"cpu request > limit2": func(c *KubeConfig) { c.WorkerCPURequest = "600m"; c.WorkerCPULimit = "0.5" },
		"zero cpu request":     func(c *KubeConfig) { c.WorkerCPURequest = "0" },
		"bad memory request":   func(c *KubeConfig) { c.WorkerMemoryRequest = "big" },
	} {
		c := base
		mod(&c)
		if _, err := NewKubernetesBackend(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	ok := base
	ok.WorkerCPURequest, ok.WorkerCPULimit = "2", "2"
	ok.WorkerMemoryRequest, ok.WorkerMemoryLimit = "1024Mi", "1Gi"
	ok.QueueTimeout = 5 * time.Second
	if b, err := NewKubernetesBackend(ok); err != nil || b.cfg.QueueTimeout != 5*time.Second {
		t.Fatalf("request equal to limit rejected: %v", err)
	}
	for in, want := range map[string]int64{"250m": 250, "2": 2000, "0.5": 500, "1Ki": 1024000, "128Mi": 128 << 20 * 1000, "1G": 1e12, "1.5Gi": 3 << 29 * 1000} {
		if got, err := parseKubeQuantity(in); err != nil || got != want {
			t.Errorf("parseKubeQuantity(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "m", "1 Gi", "1e3", "-1", "1MiB", "0x10"} {
		if _, err := parseKubeQuantity(in); err == nil {
			t.Errorf("parseKubeQuantity(%q) accepted", in)
		}
	}
}

func TestKubeWorkerResourceRequests(t *testing.T) {
	f, _, b, _ := newScaleBackend(t, func(c *KubeConfig) { c.WorkerCPURequest = "750m"; c.WorkerMemoryRequest = "1Gi" })
	mustExec(t, b, "t1")
	h := kubeTaskHash("t1")
	res := dig(f.obj("pods", "artex-w-"+h), "spec", "containers", 0, "resources")
	if dig(res, "requests", "cpu") != "750m" || dig(res, "requests", "memory") != "1Gi" || dig(res, "limits", "cpu") != "2" || dig(res, "limits", "memory") != "2Gi" {
		t.Fatalf("worker resources = %v", res)
	}
	// The proxy keeps its fixed small footprint.
	if got := dig(f.obj("pods", "artex-p-"+h), "spec", "containers", 0, "resources", "requests", "cpu"); got != "50m" {
		t.Fatalf("proxy cpu request = %v", got)
	}
}

func TestKubeScalingStatusJSON(t *testing.T) {
	f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) {
		c.IdleTimeout = 15 * time.Minute
		c.MaxActive = 3
		c.QueueTimeout = 45 * time.Second
	})
	g := newExecGate(f)
	mustExec(t, b, "idle")
	mustExec(t, b, "gone")
	clk.Advance(15 * time.Minute)
	mustExec(t, b, "idle")
	// "gone" is past the timeout, "idle" was just used.
	b.mu.Lock()
	b.scale["idle"].lastActive = clk.Now()
	b.mu.Unlock()
	if n := b.reapIdle(context.Background()); n != 1 {
		t.Fatalf("reaped %d", n)
	}
	finish := g.run(t, b, "busy", "hold-busy")
	defer func() { _ = finish() }()

	rs, err := NewRunnerServer("tok", "v", b)
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(rs.Handler())
	defer hs.Close()
	code, raw := rawGet(t, hs.URL+"/v1/tasks", "Bearer tok")
	if code != 200 {
		t.Fatalf("GET /v1/tasks = %d %s", code, raw)
	}
	var doc struct {
		Supported bool             `json:"supported"`
		Tasks     []map[string]any `json:"tasks"`
		Scaling   map[string]any   `json:"scaling"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	wantScaling := map[string]any{
		"supported": true, "idle_timeout_seconds": 900.0, "max_active": 3.0, "queue_timeout_seconds": 45.0,
		"active": 2.0, "starting": 0.0, "queued": 0.0, "scaled_to_zero": 1.0,
	}
	for k, v := range wantScaling {
		if doc.Scaling[k] != v {
			t.Errorf("scaling.%s = %v, want %v", k, doc.Scaling[k], v)
		}
	}
	cold, _ := doc.Scaling["cold_start"].(map[string]any)
	for _, k := range []string{"count", "last_ms", "p50_ms", "p95_ms", "samples_ms"} {
		if _, ok := cold[k]; !ok {
			t.Errorf("scaling.cold_start.%s missing: %v", k, cold)
		}
	}
	if cold["count"] != 3.0 {
		t.Errorf("cold_start.count = %v", cold["count"])
	}
	events, _ := doc.Scaling["events"].([]any)
	if len(events) != 4 {
		t.Fatalf("events = %v", events)
	}
	first, down := events[0].(map[string]any), events[2].(map[string]any)
	if first["kind"] != "scale_up" || first["reason"] != "first_exec" || first["task_id"] != "idle" || first["time"] == "" {
		t.Errorf("first event = %v", first)
	}
	if down["kind"] != "scale_down" || down["reason"] != "idle" || down["task_id"] != "gone" {
		t.Errorf("scale-down event = %v", down)
	}
	if _, has := down["duration_ms"]; has {
		t.Errorf("scale-down carries a duration: %v", down)
	}
	byID := map[string]map[string]any{}
	for _, tk := range doc.Tasks {
		byID[tk["task_id"].(string)] = tk
	}
	now := clk.Now().Format(time.RFC3339)
	if tk := byID["idle"]; tk["scaling_state"] != "active" || tk["in_flight"] != 0.0 || tk["last_activity"] != now ||
		tk["idle_expires_at"] != clk.Now().Add(15*time.Minute).Format(time.RFC3339) {
		t.Errorf("idle task = %v", tk)
	}
	if tk := byID["busy"]; tk["scaling_state"] != "active" || tk["in_flight"] != 1.0 || tk["idle_expires_at"] != nil {
		t.Errorf("busy task = %v", tk)
	}
	if tk := byID["gone"]; tk["scaling_state"] != "scaled_to_zero" || tk["in_flight"] != 0.0 || tk["idle_expires_at"] != nil || tk["tracked"] != true ||
		dig(tk, "worker", "state") != StateMissing || tk["proxy_ip"] == nil {
		t.Errorf("scaled-to-zero task = %v", tk)
	}

	// The typed client reads the same document.
	res, err := NewClient(hs.URL, "tok").Tasks(context.Background())
	if err != nil || res.Scaling == nil || !res.Scaling.Supported || res.Scaling.MaxActive != 3 || len(res.Scaling.Events) != 4 {
		t.Fatalf("client Tasks = %+v, %v", res.Scaling, err)
	}
}

func TestScalingStatusBackwardCompatible(t *testing.T) {
	// A runner that predates scaling: no scaling object, no per-task fields.
	old := `{"backend":"kubernetes","supported":true,"namespace":"artex","tasks":[{"task_id":"t1","tracked":true,
		"worker":{"name":"w","state":"Running","ready":true},"proxy":{"name":"p","state":"Running","ready":true},"scope_domains":[],"scope_cidrs":[]}]}`
	var res TasksResponse
	if err := json.Unmarshal([]byte(old), &res); err != nil {
		t.Fatal(err)
	}
	if res.Scaling != nil || res.Tasks[0].ScalingState != "" || res.Tasks[0].InFlight != 0 || res.Tasks[0].IdleExpiresAt != "" {
		t.Fatalf("old payload decoded as %+v", res)
	}
	// And a response without scaling omits the key instead of sending null.
	raw, _ := json.Marshal(TasksResponse{Backend: BackendDocker, Tasks: []TaskStatus{}})
	if strings.Contains(string(raw), "scaling") {
		t.Fatalf("nil scaling serialised: %s", raw)
	}
}

func TestDockerStatusReportsScalingUnsupported(t *testing.T) {
	b := newFakeDockerStatusBackend(t, &fakeDockerStatus{})
	res, err := b.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Scaling == nil || res.Scaling.Supported {
		t.Fatalf("docker scaling = %+v", res.Scaling)
	}
	raw, _ := json.Marshal(res)
	if !strings.Contains(string(raw), `"scaling":{"supported":false`) || !strings.Contains(string(raw), `"events":[]`) || !strings.Contains(string(raw), `"samples_ms":[]`) {
		t.Fatalf("docker scaling JSON = %s", raw)
	}
}

// Many execs over more tasks than slots, with the reaper running against a
// moving clock. No exec may fail, a command never runs without its pods, and the
// cap is never exceeded. Run with -race.
func TestKubeScalingStress(t *testing.T) {
	const maxActive, tasks, perTask = 2, 6, 8
	f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) {
		c.MaxActive = maxActive
		c.IdleTimeout = time.Second
		c.QueueTimeout = time.Minute
	})
	var peak atomic.Int32
	f.execFn = func(pod string, argv []string) (string, string, int) {
		// Called for probes and commands alike; the store lock is not held here.
		n := int32(0)
		f.mu.Lock()
		for name := range f.objs["pods"] {
			if strings.HasPrefix(name, "artex-w-") {
				n++
			}
		}
		_, alive := f.objs["pods"][pod]
		f.mu.Unlock()
		for {
			cur := peak.Load()
			if n <= cur || peak.CompareAndSwap(cur, n) {
				break
			}
		}
		if !alive {
			return "", "pod gone", 97
		}
		return "ok", "", 0
	}
	stop := make(chan struct{})
	var reaper sync.WaitGroup
	reaper.Add(1)
	go func() {
		defer reaper.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			clk.Advance(700 * time.Millisecond)
			b.reapIdle(context.Background())
			time.Sleep(time.Millisecond)
		}
	}()
	var wg sync.WaitGroup
	errs := make(chan error, tasks*perTask)
	for i := range tasks {
		for j := range perTask {
			wg.Add(1)
			go func() {
				defer wg.Done()
				time.Sleep(time.Duration(j) * 3 * time.Millisecond)
				res, err := b.Exec(context.Background(), fmt.Sprintf("s%d", i), execReq("true"))
				if err != nil {
					errs <- fmt.Errorf("s%d/%d: %w", i, j, err)
				} else if res.ExitCode != 0 {
					errs <- fmt.Errorf("s%d/%d: exit %d %s", i, j, res.ExitCode, res.Stderr)
				}
			}()
		}
	}
	wg.Wait()
	close(stop)
	reaper.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if p := peak.Load(); p > maxActive {
		t.Fatalf("%d worker pods existed at once with max active %d", p, maxActive)
	}
	a, w, _ := scaleCounts(b)
	if a > maxActive || w != 0 {
		t.Fatalf("active=%d waiters=%d at the end", a, w)
	}
	b.mu.Lock()
	for id, st := range b.scale {
		if st.inflight != 0 || st.queued || st.starting {
			t.Errorf("task %s left inflight=%d queued=%v starting=%v", id, st.inflight, st.queued, st.starting)
		}
	}
	b.mu.Unlock()
	// Bookkeeping matches the cluster: pods exist exactly for the active tasks.
	if got := f.count("pods"); got != 2*a {
		t.Fatalf("%d pods for %d active task(s)", got, a)
	}
}

// TestKubeCapacityFailureKeepsPendingPodsAndSlot: a start that fails because its
// pods are still unschedulable at the ready timeout (a node is being added)
// keeps the pods and the capacity slot, unlike other failed starts. The retry
// waits on the same pods, the reaper removes them with their Service and
// policies when no retry comes, and a queued task can evict them like any idle
// task.
func TestKubeCapacityFailureKeepsPendingPodsAndSlot(t *testing.T) {
	ctx := context.Background()
	pending := func(f *fakeKubeAPI, id string) {
		f.podMode["artex-w-"+kubeTaskHash(id)] = "unschedulable"
		f.podMode["artex-p-"+kubeTaskHash(id)] = "unschedulable"
	}
	gone := func(t *testing.T, f *fakeKubeAPI, id string) {
		t.Helper()
		h := kubeTaskHash(id)
		if w, p := hasPods(f, id); w || p {
			t.Fatalf("%s: pods left", id)
		}
		if f.obj("services", "artex-p-"+h) != nil || f.obj("networkpolicies", "artex-w-"+h) != nil || f.obj("networkpolicies", "artex-p-"+h) != nil {
			t.Fatalf("%s: Service or network policies left", id)
		}
	}

	t.Run("retry reuses the pods and the slot", func(t *testing.T) {
		f, _, b, _ := newScaleBackend(t, func(c *KubeConfig) { c.MaxActive = 1; c.PodReadyTimeout = 300 * time.Millisecond })
		pending(f, "a")
		if _, err := b.Exec(ctx, "a", execReq("true")); !errors.Is(err, ErrCapacity) {
			t.Fatalf("first exec: %v", err)
		}
		if w, p := hasPods(f, "a"); !w || !p {
			t.Fatal("pending pods were deleted after a capacity failure")
		}
		if a, _, _ := scaleCounts(b); a != 1 {
			t.Fatalf("active = %d, want the pending pods to hold the slot", a)
		}
		res, _ := b.Status(ctx)
		if res.Scaling.Totals.ScaleUpFailures != 1 {
			t.Fatalf("totals %+v", res.Scaling.Totals)
		}
		h := kubeTaskHash("a")
		f.setPodPhase("artex-w-"+h, "Running", true)
		f.setPodPhase("artex-p-"+h, "Running", true)
		mark := len(f.opsSnapshot())
		if _, err := b.Exec(ctx, "a", execReq("true")); err != nil {
			t.Fatalf("exec after the node arrived: %v", err)
		}
		for _, op := range f.opsSnapshot()[mark:] {
			if strings.Contains(op, "pods/") {
				t.Fatalf("retry replaced a pod: %s", op)
			}
		}
		if a, w, _ := scaleCounts(b); a != 1 || w != 0 {
			t.Fatalf("active=%d waiters=%d", a, w)
		}
	})

	t.Run("reaper removes an abandoned first start", func(t *testing.T) {
		f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) {
			c.MaxActive = 1
			c.IdleTimeout = time.Minute
			c.PodReadyTimeout = 300 * time.Millisecond
		})
		pending(f, "a")
		if _, err := b.Exec(ctx, "a", execReq("true")); !errors.Is(err, ErrCapacity) {
			t.Fatalf("first exec: %v", err)
		}
		clk.Advance(time.Minute)
		if n := b.reapIdle(ctx); n != 1 {
			t.Fatalf("reaped %d", n)
		}
		gone(t, f, "a")
		if a, _, n := scaleCounts(b); a != 0 || n != 0 {
			t.Fatalf("after reaping: active=%d states=%d", a, n)
		}
	})

	t.Run("queued task evicts the pending pods", func(t *testing.T) {
		f, _, b, _ := newScaleBackend(t, func(c *KubeConfig) {
			c.MaxActive = 1
			c.QueueTimeout = time.Minute
			c.PodReadyTimeout = 300 * time.Millisecond
		})
		pending(f, "a")
		if _, err := b.Exec(ctx, "a", execReq("true")); !errors.Is(err, ErrCapacity) {
			t.Fatalf("first exec: %v", err)
		}
		if _, err := b.Exec(ctx, "b", execReq("true")); err != nil {
			t.Fatalf("exec b: %v", err)
		}
		gone(t, f, "a")
		if a, _, n := scaleCounts(b); a != 1 || n != 1 {
			t.Fatalf("active=%d states=%d", a, n)
		}
	})

	t.Run("delete frees the slot after the pods are gone", func(t *testing.T) {
		f, _, b, _ := newScaleBackend(t, func(c *KubeConfig) { c.MaxActive = 1; c.PodReadyTimeout = 300 * time.Millisecond })
		pending(f, "a")
		if _, err := b.Exec(ctx, "a", execReq("true")); !errors.Is(err, ErrCapacity) {
			t.Fatalf("first exec: %v", err)
		}
		if err := b.Delete(ctx, "a"); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		gone(t, f, "a")
		if a, _, n := scaleCounts(b); a != 0 || n != 0 {
			t.Fatalf("after Delete: active=%d states=%d", a, n)
		}
	})
}
