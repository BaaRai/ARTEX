package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// A failed tools-table read must fall back to the last known rows, not to code
// defaults that could re-enable a tool the operator disabled (J8).
func TestToolRowsCacheKeepsLastKnownBindings(t *testing.T) {
	oldBinding, oldCapture := agent.FindingTrafficBindingEnabled(), agent.TrafficCaptureEnabled()
	lastToolRows.Lock()
	lastToolRows.rows = nil
	lastToolRows.staleAll = false
	lastToolRows.Unlock()
	t.Cleanup(func() {
		agent.SetToolResolve(nil)
		agent.SetFindingTrafficBindingEnabled(oldBinding)
		agent.SetTrafficCaptureEnabled(oldCapture)
		lastToolRows.Lock()
		lastToolRows.rows = nil
		lastToolRows.staleAll = false
		lastToolRows.Unlock()
	})
	if got := cachedToolRows(); got != nil {
		t.Fatalf("empty cache = %+v", got)
	}
	rows := []*db.Tool{{Key: "Bash", Enabled: false}}
	rememberToolRows(rows)
	if got := cachedToolRows(); len(got) != 1 || got[0].Key != "Bash" || got[0].Enabled {
		t.Fatalf("cached rows = %+v", got)
	}

	sqlDB, err := sql.Open("pgx", "postgres://127.0.0.1:1/unused?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	_ = sqlDB.Close()
	wireTools(&db.DB{DB: sqlDB}, nil)
	bash := actool.Build(actool.Spec{
		Name: "Bash", Description: "run shell",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
	resolved := agent.ToolResolve()(context.Background(), "worker", []actool.CoreTool{bash})
	for _, tl := range resolved {
		if tl.Name() == "Bash" {
			t.Fatalf("expected cached disabled Bash to be removed on failed tools read, got %+v", resolved)
		}
	}

	// If a write succeeded whose refresh failed (staleAll=true), even a cached
	// enabled row must not re-attach the tool on a subsequent DB read failure.
	rememberToolRows([]*db.Tool{{Key: "Bash", Enabled: true, Agents: []string{"worker"}}})
	lastToolRows.Lock()
	lastToolRows.staleAll = true
	lastToolRows.Unlock()
	resolvedStale := agent.ToolResolve()(context.Background(), "worker", []actool.CoreTool{bash})
	for _, tl := range resolvedStale {
		if tl.Name() == "Bash" {
			t.Fatalf("expected staleAll cached Bash to be removed on failed tools read, got %+v", resolvedStale)
		}
	}
}
