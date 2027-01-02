package ratecap

import (
	"fmt"
	"testing"
	"time"
)

// TestMutationGuardKeepsActivePauseUnderPressure checks that map eviction never
// drops an endpoint whose pause is still running, even when that pause is the
// least recently seen and the map is full. Dropping it would reset the count
// and let the loop through, a cap bypass under map pressure.
func TestMutationGuardKeepsActivePauseUnderPressure(t *testing.T) {
	c := newClock()
	g := NewMutationGuard(MutationCap{Window: time.Hour, Max: 1, Pause: time.Minute}, c.now)
	// Pause /old first: Max=1, so the second DELETE starts the pause.
	g.Check("h", "DELETE", "/old")
	if _, ok := g.Check("h", "DELETE", "/old"); ok {
		t.Fatal("/old should be paused after exceeding Max")
	}
	// A moment later, pause enough distinct endpoints to fill the map past its
	// bound, each with a later pausedUntil than /old (so /old is the LRU).
	c.advance(time.Second)
	for i := 0; i < mutationGuardKeysMax+200; i++ {
		seg := fmt.Sprintf("/seg%d", i)
		g.Check("h", "DELETE", seg)
		g.Check("h", "DELETE", seg) // second exceeds Max=1 -> this endpoint pauses too
	}
	// /old's pause is still running (advanced only 1s, Pause is 1m). It must not
	// have been evicted: a DELETE to it stays refused.
	if _, ok := g.Check("h", "DELETE", "/old"); ok {
		t.Fatal("/old pause was dropped under map pressure: mutation cap bypass")
	}
}
