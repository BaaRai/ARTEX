package ratecap

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestConnBucketSeparateFromRequest checks that the connection bucket paces
// opening a connection on its own axis, independent of the request buckets: a
// refused connection-open does not spend a request token, and a request token
// is still available after a connection-open refusal.
func TestConnBucketSeparateFromRequest(t *testing.T) {
	ctx := context.Background()
	c := newClock()
	l := NewRunLimiter(RateCap{ConnRPS: 1, ConnBurst: 1, HostRPS: 1, HostBurst: 1, MaxWait: 0}, c.now)
	if !l.HasConnRate() {
		t.Fatal("the connection bucket should be set")
	}
	// First open: the burst admits it. Second at once: the connection bucket is
	// empty and MaxWait is 0, so it is refused.
	if _, err := l.ConnAcquire(ctx); err != nil {
		t.Fatalf("first conn open: %v", err)
	}
	if _, err := l.ConnAcquire(ctx); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("second conn open should be rate limited, got %v", err)
	}
	// The request bucket is independent: a request token is still free.
	if _, err := l.Acquire(ctx, "h"); err != nil {
		t.Fatalf("request token after a conn-open refusal: %v", err)
	}
	// The connection bucket refills on its own rate.
	c.advance(time.Second)
	if _, err := l.ConnAcquire(ctx); err != nil {
		t.Fatalf("conn open after refill: %v", err)
	}
}

// TestFreshHostBucketGrantsUnderZeroWait guards against a regression where a
// per-host bucket, made on first use, took its start time from a clock read
// after the one Reserve had already taken, so the first request saw a negative
// interval and a tiny spurious wait and was refused under a zero MaxWait. It
// uses the real clock, where the two reads differ, unlike the test clock.
func TestFreshHostBucketGrantsUnderZeroWait(t *testing.T) {
	ctx := context.Background()
	l := NewRunLimiter(RateCap{HostRPS: 1, HostBurst: 1, MaxWait: 0}, nil)
	if _, err := l.Acquire(ctx, "fresh.example"); err != nil {
		t.Fatalf("the first request to a fresh host bucket must be granted, got %v", err)
	}
}

// TestConnBucketOffIsNoop checks that with no connection rate ConnAcquire is a
// no-op, so the egress proxy falls back to taking a request token on open.
func TestConnBucketOffIsNoop(t *testing.T) {
	ctx := context.Background()
	l := NewRunLimiter(RateCap{HostRPS: 1, HostBurst: 1}, newClock().now)
	if l.HasConnRate() {
		t.Fatal("no connection rate: HasConnRate should be false")
	}
	for i := 0; i < 5; i++ {
		if _, err := l.ConnAcquire(ctx); err != nil {
			t.Fatalf("ConnAcquire with no conn bucket should always pass, got %v", err)
		}
	}
}
