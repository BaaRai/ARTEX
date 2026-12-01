package sandbox

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// These tests pin the interleavings the scaling code must get right. Each one
// was written against a deliberate mutation of kube_scale.go that the other
// tests let through (see the mutation check in the branch history): a missing
// re-check under the task lock, a blocking lock where TryLock is needed, a
// queue that is not FIFO, and wake-ups that are not sent. testHook places the
// competing work exactly in the window that matters, and queueRetry is raised
// so the 1s fallback poll cannot hide a missing wake-up.

func waitUntil(what string, cond func() bool) error {
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			return &timeoutErr{what}
		}
		time.Sleep(2 * time.Millisecond)
	}
	return nil
}

type timeoutErr struct{ what string }

func (e *timeoutErr) Error() string { return "timed out waiting for " + e.what }

// The reaper lists idle tasks, then takes each task's lock. A command that
// starts in between must stop that task's scale-down.
func TestKubeReaperRechecksAfterTaskLock(t *testing.T) {
	f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) { c.IdleTimeout = time.Minute })
	g := newExecGate(f)
	mustExec(t, b, "a")
	mustExec(t, b, "b")
	clk.Advance(2 * time.Minute)
	var finishB func() error
	var once sync.Once
	b.testHook = func(point, id string) {
		if point == "reap" && id == "b" {
			once.Do(func() { finishB = g.run(t, b, "b", "hold-b") })
		}
	}
	if n := b.reapIdle(context.Background()); n != 1 {
		t.Fatalf("reaped %d, want only the idle task", n)
	}
	b.testHook = nil
	if w, p := hasPods(f, "b"); !w || !p {
		t.Fatal("reaper scaled down a task whose command had just started")
	}
	if err := finishB(); err != nil {
		t.Fatal(err)
	}
	if got := scaleEvents(b); !reflect.DeepEqual(got[len(got)-1:], []string{"scale_down/idle/a"}) {
		t.Fatalf("events = %v", got)
	}
}

// An eviction picks its victim, then takes the victim's lock. A command that
// starts on the victim in between must make it pick the next one.
func TestKubeEvictRechecksAfterVictimLock(t *testing.T) {
	f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) { c.MaxActive = 2 })
	g := newExecGate(f)
	mustExec(t, b, "a")
	clk.Advance(time.Second)
	mustExec(t, b, "b")
	clk.Advance(time.Second)
	var finishA func() error
	var once sync.Once
	b.testHook = func(point, id string) {
		if point == "evict" && id == "a" {
			once.Do(func() { finishA = g.run(t, b, "a", "hold-a") })
		}
	}
	mustExec(t, b, "c")
	b.testHook = nil
	if w, p := hasPods(f, "a"); !w || !p {
		t.Fatal("evicted a task whose command had just started")
	}
	if err := finishA(); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"a": ScaleStateActive, "b": ScaleStateZero, "c": ScaleStateActive}
	if got := scaleStates(t, b); !reflect.DeepEqual(got, want) {
		t.Fatalf("states = %v", got)
	}
}

// A victim whose lock is held (here: the reaper is deleting its pods) is
// skipped, not waited for: the scale-up evicts the next task at once.
func TestKubeEvictSkipsLockedVictim(t *testing.T) {
	f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) { c.MaxActive = 2; c.IdleTimeout = time.Minute })
	mustExec(t, b, "a")
	clk.Advance(2 * time.Minute)
	mustExec(t, b, "b")
	release := make(chan struct{})
	blocked := make(chan struct{})
	var once sync.Once
	ha := kubeTaskHash("a")
	hook := func(method, kind, name string) int {
		if method == http.MethodDelete && kind == "pods" && strings.HasSuffix(name, ha) {
			once.Do(func() { close(blocked) })
			<-release
		}
		return 0
	}
	f.hook.Store(&hook)
	reaped := make(chan int, 1)
	go func() { reaped <- b.reapIdle(context.Background()) }()
	<-blocked
	done := make(chan error, 1)
	go func() { _, err := b.Exec(context.Background(), "c", execReq("true")); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("scale-up waited for a victim locked by the reaper instead of evicting the next task")
	}
	close(release)
	if n := <-reaped; n != 1 {
		t.Fatalf("reaped %d", n)
	}
	want := map[string]string{"a": ScaleStateZero, "b": ScaleStateZero, "c": ScaleStateActive}
	if got := scaleStates(t, b); !reflect.DeepEqual(got, want) {
		t.Fatalf("states = %v", got)
	}
}

// When a slot frees up while tasks are queued, a newcomer must queue behind
// them (it must not take the slot), and only the head of the queue may take
// it, even when the head is slow to react.
func TestKubeQueueStaysFIFOWhenSlotFrees(t *testing.T) {
	f, _, b, _ := newScaleBackend(t, func(c *KubeConfig) { c.MaxActive = 1; c.QueueTimeout = 30 * time.Second })
	b.queueRetry = 50 * time.Millisecond // non-head waiters poll often: they must still not jump the queue
	g := newExecGate(f)
	finishA := g.run(t, b, "a", "hold-a")
	errs := map[string]chan error{"b": make(chan error, 1), "c": make(chan error, 1), "d": make(chan error, 1)}
	start := func(id string) {
		go func() { _, err := b.Exec(context.Background(), id, execReq("true")); errs[id] <- err }()
	}
	start("b")
	waitFor(t, "b to queue", func() bool { _, w, _ := scaleCounts(b); return w == 1 })
	start("c")
	waitFor(t, "c to queue", func() bool { _, w, _ := scaleCounts(b); return w == 2 })
	var hookErr error
	var once sync.Once
	b.testHook = func(point, id string) {
		if point != "slot-woken" || id != "b" {
			return
		}
		once.Do(func() {
			// The slot is free and b, the head, has not taken it yet. A newcomer
			// arrives, and c's poll fires a few times.
			start("d")
			hookErr = waitUntil("d to queue or start", func() bool {
				_, w, _ := scaleCounts(b)
				dw, _ := hasPods(f, "d")
				return w == 3 || dw
			})
			time.Sleep(300 * time.Millisecond)
		})
	}
	// Deleting a frees its slot (once its pods are gone) and wakes b.
	if err := b.Delete(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"b", "c", "d"} {
		select {
		case err := <-errs[id]:
			if err != nil {
				t.Fatalf("exec %s: %v", id, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("exec %s never finished", id)
		}
	}
	b.testHook = nil
	_ = finishA()
	if hookErr != nil {
		t.Fatal(hookErr)
	}
	var ups []string
	for _, e := range scaleEvents(b) {
		if strings.HasPrefix(e, "scale_up/") {
			ups = append(ups, strings.TrimPrefix(e, "scale_up/first_exec/"))
		}
	}
	if want := []string{"a", "b", "c", "d"}; !reflect.DeepEqual(ups, want) {
		t.Fatalf("scale-up order = %v, want %v (queue not FIFO)", ups, want)
	}
}

// A queued scale-up is woken when a busy task's command ends, without relying
// on the fallback poll.
func TestKubeQueueWokenWhenExecEnds(t *testing.T) {
	f, _, b, _ := newScaleBackend(t, func(c *KubeConfig) { c.MaxActive = 1; c.QueueTimeout = 30 * time.Second })
	b.queueRetry = time.Hour
	g := newExecGate(f)
	finishA := g.run(t, b, "a", "hold-a")
	done := make(chan error, 1)
	go func() { _, err := b.Exec(context.Background(), "b", execReq("true")); done <- err }()
	waitFor(t, "b to queue", func() bool { _, w, _ := scaleCounts(b); return w == 1 })
	if err := finishA(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("queued exec not woken when the busy task's command ended")
	}
}

// A queued scale-up that could not evict (the victim was locked by the reaper)
// is woken when the reaper's scale-down frees the slot.
func TestKubeQueueWokenByScaleDown(t *testing.T) {
	f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) {
		c.MaxActive = 1
		c.IdleTimeout = time.Minute
		c.QueueTimeout = 30 * time.Second
	})
	b.queueRetry = time.Hour
	mustExec(t, b, "a")
	clk.Advance(2 * time.Minute)
	release := make(chan struct{})
	blocked := make(chan struct{})
	var once sync.Once
	hook := func(method, kind, name string) int {
		if method == http.MethodDelete && kind == "pods" && strings.HasSuffix(name, kubeTaskHash("a")) {
			once.Do(func() { close(blocked) })
			<-release
		}
		return 0
	}
	f.hook.Store(&hook)
	reaped := make(chan int, 1)
	go func() { reaped <- b.reapIdle(context.Background()) }()
	<-blocked
	done := make(chan error, 1)
	go func() { _, err := b.Exec(context.Background(), "b", execReq("true")); done <- err }()
	waitFor(t, "b to queue", func() bool { _, w, _ := scaleCounts(b); return w == 1 })
	time.Sleep(50 * time.Millisecond) // b tried to evict a, failed, and waits
	close(release)
	<-reaped
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("queued exec not woken by the scale-down that freed its slot")
	}
}

// A Delete wakes a queued exec of the same task at once (it does not wait for
// the queue timeout or the fallback poll).
func TestKubeDeleteWakesQueuedExecOfSameTask(t *testing.T) {
	f, _, b, _ := newScaleBackend(t, func(c *KubeConfig) { c.MaxActive = 1; c.QueueTimeout = time.Hour })
	b.queueRetry = time.Hour
	g := newExecGate(f)
	finishA := g.run(t, b, "a", "hold-a")
	done := make(chan error, 1)
	go func() { _, err := b.Exec(context.Background(), "q", execReq("true")); done <- err }()
	waitFor(t, "q to queue", func() bool { _, w, _ := scaleCounts(b); return w == 1 })
	delErr := make(chan error, 1)
	go func() { delErr <- b.Delete(context.Background(), "q") }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "deleted") {
			t.Fatalf("queued exec of a deleted task = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("queued exec not released by Delete")
	}
	<-delErr
	_ = finishA()
	if _, w, _ := scaleCounts(b); w != 0 {
		t.Fatalf("waiters = %d", w)
	}
}
