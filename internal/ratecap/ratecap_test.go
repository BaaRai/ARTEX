package ratecap

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunLimiterHostMapBounded(t *testing.T) {
	c := newClock() // frozen: buckets stay in deficit, so none prunes as "full"
	l := NewRunLimiter(RateCap{HostRPS: 1, HostBurst: 1, MaxWait: 0}, c.now)
	for i := 0; i < runLimiterHostsMax+200; i++ {
		l.Reserve(fmt.Sprintf("host-%d", i))
	}
	l.mu.Lock()
	n := len(l.hosts)
	l.mu.Unlock()
	if n > runLimiterHostsMax {
		t.Fatalf("host map grew to %d, over the bound %d: every bucket saturated and none evicted", n, runLimiterHostsMax)
	}
}

// fakeClock is a clock the test moves by hand, so a limiter's waits are exact
// and no test sleeps.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Unix(0, 0)} }

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestRateCapOffIsNoOp(t *testing.T) {
	l := NewRunLimiter(RateCap{}, newClock().now)
	if !l.Off() {
		t.Fatal("zero cap should be off")
	}
	for i := 0; i < 1000; i++ {
		wait, retry, ok := l.Reserve("example.com")
		if !ok || wait != 0 || retry != 0 {
			t.Fatalf("off cap refused or paced: wait=%v retry=%v ok=%v", wait, retry, ok)
		}
	}
	if retry, err := l.Acquire(context.Background(), "example.com"); err != nil || retry != 0 {
		t.Fatalf("off cap Acquire: retry=%v err=%v", retry, err)
	}
}

func TestNilLimiterAllows(t *testing.T) {
	var l *RunLimiter
	if !l.Off() {
		t.Fatal("nil limiter should be off")
	}
	if _, _, ok := l.Reserve("h"); !ok {
		t.Fatal("nil limiter should allow")
	}
	if _, err := l.Acquire(context.Background(), "h"); err != nil {
		t.Fatalf("nil limiter Acquire err=%v", err)
	}
}

func TestHostBucketBurstThenRefill(t *testing.T) {
	c := newClock()
	// One per second per host, burst of 2, willing to wait up to 5s.
	l := NewRunLimiter(RateCap{HostRPS: 1, HostBurst: 2, MaxWait: 5 * time.Second}, c.now)

	// Burst: the first two go at once.
	for i := 0; i < 2; i++ {
		wait, _, ok := l.Reserve("a")
		if !ok || wait != 0 {
			t.Fatalf("burst req %d: wait=%v ok=%v, want wait 0 ok true", i, wait, ok)
		}
	}
	// Third waits one second for the next token (bucket now one token in deficit).
	wait, _, ok := l.Reserve("a")
	if !ok || wait != time.Second {
		t.Fatalf("third req: wait=%v ok=%v, want wait 1s ok true", wait, ok)
	}
	// Two seconds cover the deficit and refill one token, so the next reservation
	// is immediate again.
	c.advance(2 * time.Second)
	wait, _, ok = l.Reserve("a")
	if !ok || wait != 0 {
		t.Fatalf("after refill: wait=%v ok=%v, want wait 0 ok true", wait, ok)
	}
}

func TestRefuseOverMaxWaitAndRollBack(t *testing.T) {
	c := newClock()
	// burst 1, no willingness to wait: the second concurrent request is refused.
	l := NewRunLimiter(RateCap{HostRPS: 1, HostBurst: 1, MaxWait: 0}, c.now)

	if wait, _, ok := l.Reserve("a"); !ok || wait != 0 {
		t.Fatalf("first: wait=%v ok=%v", wait, ok)
	}
	wait, retry, ok := l.Reserve("a")
	if ok {
		t.Fatalf("second should be refused, got ok wait=%v", wait)
	}
	if retry != time.Second {
		t.Fatalf("retryAfter=%v, want 1s", retry)
	}
	// The refusal must not have spent a token: after the retry-after passes, the
	// next request goes at once.
	c.advance(time.Second)
	if wait, _, ok := l.Reserve("a"); !ok || wait != 0 {
		t.Fatalf("after retry-after: wait=%v ok=%v, want wait 0 ok true (refusal leaked a token)", wait, ok)
	}
}

func TestTwoRunsDoNotShareABucket(t *testing.T) {
	c := newClock()
	cp := RateCap{HostRPS: 1, HostBurst: 1, MaxWait: 0}
	run1 := NewRunLimiter(cp, c.now)
	run2 := NewRunLimiter(cp, c.now)

	if _, _, ok := run1.Reserve("a"); !ok {
		t.Fatal("run1 first should pass")
	}
	if _, _, ok := run1.Reserve("a"); ok {
		t.Fatal("run1 second should be refused")
	}
	// run2 is untouched by run1 exhausting its bucket.
	if _, _, ok := run2.Reserve("a"); !ok {
		t.Fatal("run2 first should pass, buckets are not shared across runs")
	}
}

func TestTwoHostsAreIndependent(t *testing.T) {
	c := newClock()
	l := NewRunLimiter(RateCap{HostRPS: 1, HostBurst: 1, MaxWait: 0}, c.now)
	if _, _, ok := l.Reserve("a"); !ok {
		t.Fatal("host a first should pass")
	}
	if _, _, ok := l.Reserve("a"); ok {
		t.Fatal("host a second should be refused")
	}
	if _, _, ok := l.Reserve("b"); !ok {
		t.Fatal("host b should have its own bucket")
	}
}

func TestRunWideBucketSharedAcrossHosts(t *testing.T) {
	c := newClock()
	// Run-wide burst of 2, no per-host bucket.
	l := NewRunLimiter(RateCap{RunRPS: 1, RunBurst: 2, MaxWait: 0}, c.now)
	if _, _, ok := l.Reserve("a"); !ok {
		t.Fatal("run req 1 (host a) should pass")
	}
	if _, _, ok := l.Reserve("b"); !ok {
		t.Fatal("run req 2 (host b) should pass")
	}
	// The run-wide burst is spent regardless of which host is next.
	if _, _, ok := l.Reserve("c"); ok {
		t.Fatal("run req 3 (host c) should be refused: the run-wide bucket is shared")
	}
}

func TestRunAndHostBucketsBothApply(t *testing.T) {
	c := newClock()
	// Run-wide allows 3 at once; each host allows 1.
	l := NewRunLimiter(RateCap{RunRPS: 1, RunBurst: 3, HostRPS: 1, HostBurst: 1, MaxWait: 0}, c.now)
	if _, _, ok := l.Reserve("a"); !ok {
		t.Fatal("host a first should pass")
	}
	// The host bucket for a is empty even though the run-wide bucket has tokens.
	if _, _, ok := l.Reserve("a"); ok {
		t.Fatal("host a second should be refused by its per-host bucket")
	}
}

func TestParallelNeverAdmitsOverBurst(t *testing.T) {
	c := newClock() // frozen: no tokens accrue during the test
	const burst = 50
	l := NewRunLimiter(RateCap{RunRPS: 1, RunBurst: burst, MaxWait: 0}, c.now)

	var admitted atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 500; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, ok := l.Reserve("a"); ok {
				admitted.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := admitted.Load(); got != burst {
		t.Fatalf("admitted %d, want exactly %d: the limiter admitted over its burst under concurrency", got, burst)
	}
}

func TestAcquireProceedsAndRefuses(t *testing.T) {
	c := newClock()
	l := NewRunLimiter(RateCap{HostRPS: 1, HostBurst: 1, MaxWait: 0}, c.now)
	if retry, err := l.Acquire(context.Background(), "a"); err != nil || retry != 0 {
		t.Fatalf("first Acquire: retry=%v err=%v", retry, err)
	}
	retry, err := l.Acquire(context.Background(), "a")
	if err != ErrRateLimited {
		t.Fatalf("second Acquire err=%v, want ErrRateLimited", err)
	}
	if retry != time.Second {
		t.Fatalf("second Acquire retry=%v, want 1s", retry)
	}
}

func TestAcquireContextCancelDuringWait(t *testing.T) {
	c := newClock()
	// burst 1, but willing to wait a long time; the second request would wait.
	l := NewRunLimiter(RateCap{HostRPS: 1, HostBurst: 1, MaxWait: time.Hour}, c.now)
	if _, err := l.Acquire(context.Background(), "a"); err != nil {
		t.Fatalf("first Acquire err=%v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled: the bounded wait returns at once
	_, err := l.Acquire(ctx, "a")
	if err != context.Canceled {
		t.Fatalf("Acquire on cancelled ctx err=%v, want context.Canceled", err)
	}
}

func TestValidate(t *testing.T) {
	ok := []RateCap{
		{},
		{RunRPS: 5, RunBurst: 10, MaxWait: time.Second},
		{HostRPS: 2, HostBurst: 2},
		{RunRPS: 1, RunBurst: 1, HostRPS: 1, HostBurst: 1, MaxWait: 30 * time.Second},
	}
	for i, cp := range ok {
		if err := cp.Validate(); err != nil {
			t.Errorf("ok[%d] %+v: unexpected error %v", i, cp, err)
		}
	}
	bad := []RateCap{
		{RunRPS: 5, RunBurst: 0},              // burst below 1 admits nothing
		{HostRPS: 5, HostBurst: 0.5},          // same per host
		{RunRPS: 1, RunBurst: 1, MaxWait: -1}, // negative wait
		{RunRPS: -1, RunBurst: 1},             // negative rate is not off
		{HostRPS: -2},                         // negative rate is not off
		{RunBurst: 5},                         // burst with no rate never refills
		{HostBurst: 5},                        // same per host
		{MaxWait: time.Second},                // a wait with no bucket limits nothing
	}
	for i, cp := range bad {
		if err := cp.Validate(); err == nil {
			t.Errorf("bad[%d] %+v: want an error, got nil", i, cp)
		}
	}
}

func TestLooserThan(t *testing.T) {
	base := RateCap{RunRPS: 5, RunBurst: 10, HostRPS: 2, HostBurst: 4, MaxWait: time.Second}
	looser := []RateCap{
		{RunRPS: 6, RunBurst: 10, HostRPS: 2, HostBurst: 4, MaxWait: time.Second},     // higher run rate
		{RunRPS: 5, RunBurst: 11, HostRPS: 2, HostBurst: 4, MaxWait: time.Second},     // higher run burst
		{RunRPS: 5, RunBurst: 10, HostRPS: 3, HostBurst: 4, MaxWait: time.Second},     // higher host rate
		{RunRPS: 5, RunBurst: 10, HostRPS: 2, HostBurst: 9, MaxWait: time.Second},     // higher host burst
		{RunRPS: 5, RunBurst: 10, HostRPS: 2, HostBurst: 4, MaxWait: 2 * time.Second}, // longer wait
		{RunRPS: 0, RunBurst: 0, HostRPS: 2, HostBurst: 4, MaxWait: time.Second},      // run bucket dropped
		{RunRPS: 5, RunBurst: 10, HostRPS: 0, HostBurst: 0, MaxWait: time.Second},     // host bucket dropped
		{}, // everything dropped
	}
	for i, c := range looser {
		if !c.LooserThan(base) {
			t.Errorf("looser[%d] %+v: LooserThan(base) = false, want true", i, c)
		}
	}
	notLooser := []RateCap{
		base, // equal
		{RunRPS: 4, RunBurst: 9, HostRPS: 1, HostBurst: 3, MaxWait: 0},            // tighter on every axis
		{RunRPS: 5, RunBurst: 10, HostRPS: 2, HostBurst: 4, MaxWait: time.Second}, // equal again
	}
	for i, c := range notLooser {
		if c.LooserThan(base) {
			t.Errorf("notLooser[%d] %+v: LooserThan(base) = true, want false", i, c)
		}
	}
	// Setting a bucket that the base left off is tighter, not looser.
	off := RateCap{RunRPS: 5, RunBurst: 10}
	withHost := RateCap{RunRPS: 5, RunBurst: 10, HostRPS: 1, HostBurst: 1}
	if withHost.LooserThan(off) {
		t.Error("adding a host bucket should be tighter, not looser")
	}
	if !off.LooserThan(withHost) {
		t.Error("dropping the host bucket should be looser")
	}
}

// TestLooserThanConnectionAxis covers the connection bucket, which does not act
// alone: with it off a SOCKS5 open takes a request token, so setting it when the
// base had none loosens the opens whenever the base paced them through a request
// bucket. Base fully off left opens unlimited, so setting a bucket is a tightening.
func TestLooserThanConnectionAxis(t *testing.T) {
	type pair struct {
		name       string
		c, base    RateCap
		wantLooser bool
	}
	cases := []pair{
		{
			name:       "set conn, base off with a run bucket pacing opens",
			c:          RateCap{RunRPS: 1, RunBurst: 1, ConnRPS: 1000, ConnBurst: 1000},
			base:       RateCap{RunRPS: 1, RunBurst: 1},
			wantLooser: true,
		},
		{
			name:       "set conn, base off with a host bucket pacing opens",
			c:          RateCap{HostRPS: 1, HostBurst: 1, ConnRPS: 1000, ConnBurst: 1000},
			base:       RateCap{HostRPS: 1, HostBurst: 1},
			wantLooser: true,
		},
		{
			name:       "set conn, base fully off (opens already unlimited) is a tightening",
			c:          RateCap{ConnRPS: 1000, ConnBurst: 1000},
			base:       RateCap{},
			wantLooser: false,
		},
		{
			name:       "drop conn, base had one is looser",
			c:          RateCap{RunRPS: 1, RunBurst: 1},
			base:       RateCap{RunRPS: 1, RunBurst: 1, ConnRPS: 1000, ConnBurst: 1000},
			wantLooser: true,
		},
		{
			name:       "both set, higher conn rate is looser",
			c:          RateCap{RunRPS: 1, RunBurst: 1, ConnRPS: 20, ConnBurst: 20},
			base:       RateCap{RunRPS: 1, RunBurst: 1, ConnRPS: 10, ConnBurst: 10},
			wantLooser: true,
		},
		{
			name:       "both set, lower conn rate is a tightening",
			c:          RateCap{RunRPS: 1, RunBurst: 1, ConnRPS: 5, ConnBurst: 5},
			base:       RateCap{RunRPS: 1, RunBurst: 1, ConnRPS: 10, ConnBurst: 10},
			wantLooser: false,
		},
	}
	for _, tc := range cases {
		if got := tc.c.LooserThan(tc.base); got != tc.wantLooser {
			t.Errorf("%s: LooserThan = %v, want %v", tc.name, got, tc.wantLooser)
		}
	}
}

func TestRetryAfterSeconds(t *testing.T) {
	cases := map[time.Duration]string{
		0:                       "0",
		-time.Second:            "0",
		time.Millisecond:        "1", // rounds up to at least 1
		time.Second:             "1",
		1500 * time.Millisecond: "2",
		10 * time.Second:        "10",
	}
	for d, want := range cases {
		if got := RetryAfterSeconds(d); got != want {
			t.Errorf("RetryAfterSeconds(%v)=%q, want %q", d, got, want)
		}
	}
}
