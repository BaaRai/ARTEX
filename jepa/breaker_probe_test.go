package jepa

import (
	"testing"
	"time"
)

func TestBreakerStaleProbeAbortDoesNotReleaseActiveProbe(t *testing.T) {
	var b breaker
	b.pause = time.Second
	t0 := time.Unix(100, 0)
	for range breakerFailureThreshold {
		b.fail(t0)
	}
	// Stale closed-state call (id=0) must not release a half-open probe.
	ok1, id1 := b.allow(t0.Add(2 * time.Second))
	if !ok1 || id1 == 0 {
		t.Fatalf("first probe allow=(%v,%d), want (true, >0)", ok1, id1)
	}
	b.probeAborted(0)
	if ok2, _ := b.allow(t0.Add(2 * time.Second)); ok2 {
		t.Fatal("stale probeAborted(0) released active half-open probe")
	}
	// Aborting an old probe id after a new cycle starts must not clear the new probe.
	b.probeAborted(id1)
	ok3, id3 := b.allow(t0.Add(2 * time.Second))
	if !ok3 || id3 == id1 {
		t.Fatalf("second probe allow=(%v,%d), want (true, !=%d)", ok3, id3, id1)
	}
	b.probeAborted(id1)
	if ok4, _ := b.allow(t0.Add(2 * time.Second)); ok4 {
		t.Fatal("stale probeAborted(oldID) released newer half-open probe")
	}
}
