package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A failed tools-table read must fall back to the last known rows, not to code
// defaults that could re-enable a tool the operator disabled (J8).
func TestToolRowsCacheKeepsLastKnownBindings(t *testing.T) {
	lastToolRows.Lock()
	lastToolRows.rows = nil
	lastToolRows.Unlock()
	if got := cachedToolRows(); got != nil {
		t.Fatalf("empty cache = %+v", got)
	}
	rows := []*db.Tool{{Key: "Bash", Enabled: false}}
	rememberToolRows(rows)
	if got := cachedToolRows(); len(got) != 1 || got[0].Key != "Bash" || got[0].Enabled {
		t.Fatalf("cached rows = %+v", got)
	}
	lastToolRows.Lock()
	lastToolRows.rows = nil
	lastToolRows.Unlock()
}
