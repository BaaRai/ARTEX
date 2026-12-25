package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestParallelSlotCapConfigAndEnv(t *testing.T) {
	t.Setenv("ARTEX_LLM_MAX_PARALLEL_SLOTS", "")
	ts := &ToolSet{}
	if got := ts.effectiveParallelSlots(); got != 0 {
		t.Fatalf("default effectiveParallelSlots=%d, want 0 (unlimited)", got)
	}

	t.Setenv("ARTEX_LLM_MAX_PARALLEL_SLOTS", "2")
	if got := ts.effectiveParallelSlots(); got != 2 {
		t.Fatalf("env effectiveParallelSlots=%d, want 2", got)
	}

	ts.SetMaxParallelSlots(4)
	if got := ts.effectiveParallelSlots(); got != 4 {
		t.Fatalf("explicit effectiveParallelSlots=%d, want 4", got)
	}

	ts.SetMaxParallelSlots(0)
	if got := ts.effectiveParallelSlots(); got != 2 {
		t.Fatalf("cleared explicit cap should fall back to env (2), got %d", got)
	}

	t.Setenv("ARTEX_LLM_MAX_PARALLEL_SLOTS", "-3")
	if got := ts.effectiveParallelSlots(); got != 0 {
		t.Fatalf("negative env cap=%d, want 0", got)
	}
}

func TestCountActiveParallelIntentSlots(t *testing.T) {
	now := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	futurePayload, _ := json.Marshal(map[string]any{
		"summary":    "wait for maintenance window",
		"not_before": now.Add(2 * time.Hour).Format(time.RFC3339),
	})
	pastPayload, _ := json.Marshal(map[string]any{
		"summary":    "already due",
		"not_before": now.Add(-10 * time.Minute).Format(time.RFC3339),
	})

	nodes := []*db.Node{
		{ID: 1, Kind: db.KindIntent, State: "running", Payload: json.RawMessage(`{"summary":"active 1"}`)},
		{ID: 2, Kind: db.KindIntent, State: "open", Payload: pastPayload},
		{ID: 3, Kind: db.KindIntent, State: "open", Payload: futurePayload}, // future-scheduled: does not consume live slot
		{ID: 4, Kind: db.KindIntent, State: "done", Payload: json.RawMessage(`{"summary":"finished"}`)},
		{ID: 5, Kind: db.KindIntent, State: "exhausted", Payload: json.RawMessage(`{"summary":"exhausted"}`)},
		{ID: 6, Kind: db.KindIntent, State: "stopped", Payload: json.RawMessage(`{"summary":"stopped"}`)},
	}

	if got := countActiveParallelIntentSlots(nodes, now); got != 2 {
		t.Fatalf("countActiveParallelIntentSlots=%d, want 2", got)
	}
}

func TestCheckParallelSlotLimitGuardsShallowParallelism(t *testing.T) {
	now := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)

	// Uncapped (0) allows any active count.
	if err := checkParallelSlotLimit(10, 0, "", now); err != nil {
		t.Fatalf("uncapped should allow dispatch, got %v", err)
	}

	// Below cap allows dispatch.
	if err := checkParallelSlotLimit(1, 2, "", now); err != nil {
		t.Fatalf("1/2 slots should allow dispatch, got %v", err)
	}

	// At cap refuses shallow parallel dispatch.
	err := checkParallelSlotLimit(2, 2, "", now)
	if err == nil || !strings.Contains(err.Error(), "parallel worker slot cap reached") {
		t.Fatalf("2/2 slots should refuse dispatch, got %v", err)
	}

	// Future-scheduled intent is allowed even when live slots are full.
	future := now.Add(time.Hour).Format(time.RFC3339)
	if err := checkParallelSlotLimit(2, 2, future, now); err != nil {
		t.Fatalf("future-scheduled intent should bypass live slot cap, got %v", err)
	}
}
