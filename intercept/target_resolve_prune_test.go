package intercept

import (
	"fmt"
	"testing"
	"time"
)

func TestResolveCachePruneBoundsEntries(t *testing.T) {
	now := time.Now()
	c := &resolveCache{
		now:     func() time.Time { return now },
		entries: map[string]resolution{},
		flights: map[string]*resolveFlight{},
	}
	// Over the cap: half expired, half fresh.
	for i := 0; i < maxResolveEntries+16; i++ {
		at := now.Add(-resolveCacheTTL - time.Second)
		if i%2 == 0 {
			at = now
		}
		c.entries[fmt.Sprintf("h%d.example", i)] = resolution{ips: []string{"192.0.2.1"}, at: at}
	}
	c.pruneLocked()
	if len(c.entries) > maxResolveEntries {
		t.Fatalf("entries after prune = %d, want <= %d", len(c.entries), maxResolveEntries)
	}
	// All remaining entries must be fresh (expired swept first).
	for host, e := range c.entries {
		if now.Sub(e.at) >= resolveCacheTTL {
			t.Fatalf("expired entry %s survived prune", host)
		}
	}
}
