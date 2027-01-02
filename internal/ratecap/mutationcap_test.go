package ratecap

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMutationGuardKeyMapBounded(t *testing.T) {
	c := newClock()
	g := NewMutationGuard(MutationCap{Window: time.Hour, Max: 5, Pause: time.Minute}, c.now)
	for i := 0; i < mutationGuardKeysMax+200; i++ {
		// /seg<i> stays literal (not a numeric id), so each i is its own endpoint.
		g.Check("h", "DELETE", fmt.Sprintf("/seg%d", i))
	}
	g.mu.Lock()
	n := len(g.keys)
	g.mu.Unlock()
	if n > mutationGuardKeysMax {
		t.Fatalf("endpoint map grew to %d, over the bound %d", n, mutationGuardKeysMax)
	}
}

func mcap() MutationCap {
	return MutationCap{Window: time.Minute, Max: 2, Pause: 5 * time.Minute}
}

func TestMutationCapOffAllows(t *testing.T) {
	g := NewMutationGuard(MutationCap{}, newClock().now)
	if !g.Off() {
		t.Fatal("zero cap should be off")
	}
	for i := 0; i < 100; i++ {
		if _, ok := g.Check("h", "DELETE", "/x"); !ok {
			t.Fatal("off guard refused a request")
		}
	}
	var nilg *MutationGuard
	if _, ok := nilg.Check("h", "DELETE", "/x"); !ok {
		t.Fatal("nil guard should allow")
	}
}

func TestMutationSafeVerbsNeverHeld(t *testing.T) {
	c := newClock()
	g := NewMutationGuard(mcap(), c.now)
	// Drive the endpoint into a pause with DELETEs.
	for i := 0; i < 3; i++ {
		g.Check("h", "DELETE", "/x")
	}
	// GET on the same endpoint still goes while DELETE is paused.
	for i := 0; i < 10; i++ {
		if _, ok := g.Check("h", "GET", "/x"); !ok {
			t.Fatal("GET was held by the mutation cap")
		}
	}
	if _, ok := g.Check("h", "DELETE", "/x"); ok {
		t.Fatal("DELETE should be paused")
	}
}

func TestMutationPauseThenResume(t *testing.T) {
	c := newClock()
	g := NewMutationGuard(mcap(), c.now) // Max 2, Window 1m, Pause 5m

	// Two go, the third is over the limit and starts the pause.
	for i := 0; i < 2; i++ {
		if _, ok := g.Check("h", "POST", "/x"); !ok {
			t.Fatalf("POST %d should pass", i)
		}
	}
	retry, ok := g.Check("h", "POST", "/x")
	if ok {
		t.Fatal("third POST should be refused")
	}
	if retry != 5*time.Minute {
		t.Fatalf("retryAfter = %s, want 5m", retry)
	}
	// Still held part way through the pause.
	c.advance(4 * time.Minute)
	if _, ok := g.Check("h", "POST", "/x"); ok {
		t.Fatal("POST should still be held during the pause")
	}
	// After the pause the endpoint is free again.
	c.advance(2 * time.Minute)
	if _, ok := g.Check("h", "POST", "/x"); !ok {
		t.Fatal("POST should pass once the pause is over")
	}
}

func TestMutationWindowAgesOut(t *testing.T) {
	c := newClock()
	g := NewMutationGuard(mcap(), c.now) // Max 2, Window 1m
	g.Check("h", "DELETE", "/x")
	g.Check("h", "DELETE", "/x")
	// Past the window the earlier hits no longer count, so two more go without a
	// pause.
	c.advance(2 * time.Minute)
	if _, ok := g.Check("h", "DELETE", "/x"); !ok {
		t.Fatal("first DELETE after the window should pass")
	}
	if _, ok := g.Check("h", "DELETE", "/x"); !ok {
		t.Fatal("second DELETE after the window should pass")
	}
	if _, ok := g.Check("h", "DELETE", "/x"); ok {
		t.Fatal("third should be refused again")
	}
}

func TestMutationCollapsesPathIDs(t *testing.T) {
	c := newClock()
	g := NewMutationGuard(mcap(), c.now)
	// A loop walking ids is one endpoint, so it trips the cap.
	if _, ok := g.Check("h", "DELETE", "/users/1"); !ok {
		t.Fatal("1 should pass")
	}
	if _, ok := g.Check("h", "DELETE", "/users/2"); !ok {
		t.Fatal("2 should pass")
	}
	if _, ok := g.Check("h", "DELETE", "/users/3"); ok {
		t.Fatal("3 should be refused: /users/{id} is one endpoint")
	}
}

func TestMutationEndpointsAndRunsIndependent(t *testing.T) {
	c := newClock()
	g := NewMutationGuard(mcap(), c.now)
	// Exhaust /a; /b and another method and another host are untouched.
	for i := 0; i < 3; i++ {
		g.Check("h", "DELETE", "/a")
	}
	if _, ok := g.Check("h", "DELETE", "/b"); !ok {
		t.Fatal("/b should have its own count")
	}
	if _, ok := g.Check("h", "POST", "/a"); !ok {
		t.Fatal("POST /a is a different endpoint from DELETE /a")
	}
	if _, ok := g.Check("other", "DELETE", "/a"); !ok {
		t.Fatal("another host is a different endpoint")
	}
	// Two runs do not share a guard.
	g2 := NewMutationGuard(mcap(), c.now)
	if _, ok := g2.Check("h", "DELETE", "/a"); !ok {
		t.Fatal("a second run should start with a fresh count")
	}
}

func TestMutationParallelPausesOnce(t *testing.T) {
	c := newClock() // frozen
	g := NewMutationGuard(MutationCap{Window: time.Minute, Max: 10, Pause: time.Minute}, c.now)
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := g.Check("h", "DELETE", "/x"); ok {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != 10 {
		t.Fatalf("allowed %d, want exactly 10 (Max) under concurrency", got)
	}
}

func TestMutationValidate(t *testing.T) {
	ok := []MutationCap{{}, {Window: time.Minute, Max: 5, Pause: time.Minute}}
	for i, c := range ok {
		if err := c.Validate(); err != nil {
			t.Errorf("ok[%d] %+v: %v", i, c, err)
		}
	}
	bad := []MutationCap{
		{Window: time.Minute, Max: 0, Pause: time.Minute},  // window+pause but no count
		{Max: 5, Pause: time.Minute},                       // count but no window
		{Window: time.Minute, Max: 5},                      // count but no pause
		{Window: -1, Max: 5, Pause: time.Minute},           // negative window
		{Window: time.Minute, Max: -1, Pause: time.Minute}, // negative max
		{Window: time.Minute, Max: 5, Pause: -1},           // negative pause
		{Window: -1, Pause: -1},                            // negative-only, Max 0: not off, must be rejected
	}
	for i, c := range bad {
		if err := c.Validate(); err == nil {
			t.Errorf("bad[%d] %+v: want an error", i, c)
		}
	}
}

func TestMutationLooserThan(t *testing.T) {
	base := MutationCap{Window: time.Minute, Max: 5, Pause: time.Minute}
	looser := []MutationCap{
		{Window: time.Minute, Max: 6, Pause: time.Minute},      // higher count
		{Window: time.Minute, Max: 5, Pause: 30 * time.Second}, // shorter pause
		{Window: 30 * time.Second, Max: 5, Pause: time.Minute}, // shorter window
		{}, // off is loosest
	}
	for i, c := range looser {
		if !c.LooserThan(base) {
			t.Errorf("looser[%d] %+v: want looser", i, c)
		}
	}
	if base.LooserThan(base) {
		t.Error("equal is not looser")
	}
	tighter := MutationCap{Window: 2 * time.Minute, Max: 3, Pause: 2 * time.Minute}
	if tighter.LooserThan(base) {
		t.Error("tighter should not be looser")
	}
}
