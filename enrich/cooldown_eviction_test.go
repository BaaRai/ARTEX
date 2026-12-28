package enrich

import (
	"fmt"
	"testing"
	"time"
)

// Expired cooldown entries are evicted once the map passes its bound;
// entries still inside the cooldown window survive the sweep.
func TestOnCooldownEvictsExpiredEntries(t *testing.T) {
	e := &Engine{jobs: make(chan job, 8), closed: make(chan struct{})}
	old := time.Now().Add(-cooldown - time.Minute)
	for i := range maxCooldownEntries + 100 {
		e.cool.Store(fmt.Sprintf("stale:%d", i), old)
	}
	e.cool.Store("fresh", time.Now())
	e.coolN.Store(maxCooldownEntries + 101)

	if e.onCooldown(job{kind: jobDNS, id: 1, arg: "example.test"}) {
		t.Fatal("first call for a new job reported on cooldown")
	}
	if _, ok := e.cool.Load("stale:0"); ok {
		t.Fatal("expired cooldown entry survived the sweep")
	}
	if _, ok := e.cool.Load("fresh"); !ok {
		t.Fatal("entry inside the cooldown window was evicted")
	}
}
