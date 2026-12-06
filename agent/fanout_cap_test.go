package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// Onda 3.1 (fan-out effort-aware): the cap travels on ctx like StepCategory
// does (step_category.go) so add_intent can enforce it without plumbing
// changes through the tool schema. Default 0 = uncapped (parity with today's
// prompt-only "at most 4" advisory).

func TestFanoutCapCtxRoundtrip(t *testing.T) {
	if got := FanoutCapFrom(context.Background()); got != 0 {
		t.Fatalf("default FanoutCapFrom = %d, want 0 (uncapped)", got)
	}
	ctx := WithFanoutCap(context.Background(), 2)
	if got := FanoutCapFrom(ctx); got != 2 {
		t.Fatalf("FanoutCapFrom after WithFanoutCap(2) = %d, want 2", got)
	}
}

// One batch with distinct priorities; expected survivors under cap 2 are the
// items with priority 9 and 7 (stable: original order preserved on ties).
const fanoutBatch = `{"intents":[` +
	`{"summary":"direction five","priority":5},` +
	`{"summary":"direction nine","priority":9},` +
	`{"summary":"direction seven","priority":7},` +
	`{"summary":"direction one","priority":1}]}`

type fanoutOut struct {
	IDs    []int64           `json:"ids"`
	Errors map[string]string `json:"errors"`
}

func TestAddIntentBatchUncappedByDefault(t *testing.T) {
	store := testDB(t).Exploration(mustCreateExploration(t))
	tsx := NewToolSet(store, "planner")
	res, err := tsx.addIntent().Call(t.Context(), json.RawMessage(fanoutBatch), nil)
	if err != nil || res.IsError {
		t.Fatalf("add_intent batch: err=%v res=%s", err, res.Flatten())
	}
	var out fanoutOut
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("parse result %q: %v", res.Flatten(), err)
	}
	if len(out.IDs) != 4 {
		t.Fatalf("want 4 ids uncapped, got ids=%v errors=%v", out.IDs, out.Errors)
	}
	for i, id := range out.IDs {
		if id <= 0 {
			t.Fatalf("intent #%d not created: ids=%v errors=%v", i, out.IDs, out.Errors)
		}
	}
}

func TestAddIntentBatchTruncatedByFanoutCap(t *testing.T) {
	store := testDB(t).Exploration(mustCreateExploration(t))
	tsx := NewToolSet(store, "planner")
	ctx := WithFanoutCap(t.Context(), 2)
	res, err := tsx.addIntent().Call(ctx, json.RawMessage(fanoutBatch), nil)
	if err != nil || res.IsError {
		t.Fatalf("add_intent batch under cap: err=%v res=%s", err, res.Flatten())
	}
	flat := res.Flatten()
	var out fanoutOut
	if err := json.Unmarshal([]byte(flat), &out); err != nil {
		t.Fatalf("parse result %q: %v", flat, err)
	}
	// Review Focus #1: truncated, never rejected wholesale — top priorities
	// survive, overflow gets id=0 + a cap explanation, and the whole result
	// carries a "capped" warning.
	if out.IDs[1] <= 0 || out.IDs[2] <= 0 {
		t.Fatalf("top-priority intents must survive the cap: ids=%v errors=%v", out.IDs, out.Errors)
	}
	if out.IDs[0] != 0 || out.IDs[3] != 0 {
		t.Fatalf("overflow intents must be dropped (id=0): ids=%v errors=%v", out.IDs, out.Errors)
	}
	if !strings.Contains(out.Errors["0"], "cap") || !strings.Contains(out.Errors["3"], "cap") {
		t.Fatalf("dropped items need a cap explanation in errors: %v", out.Errors)
	}
	if !strings.Contains(strings.ToLower(flat), "capped") {
		t.Fatalf("result must carry a 'capped' warning, got %q", flat)
	}
}

func TestAddIntentCapAboveLenIsNoop(t *testing.T) {
	store := testDB(t).Exploration(mustCreateExploration(t))
	tsx := NewToolSet(store, "planner")
	ctx := WithFanoutCap(t.Context(), 9)
	res, err := tsx.addIntent().Call(ctx, json.RawMessage(fanoutBatch), nil)
	if err != nil || res.IsError {
		t.Fatalf("add_intent batch cap>len: err=%v res=%s", err, res.Flatten())
	}
	if strings.Contains(strings.ToLower(res.Flatten()), "capped") {
		t.Fatalf("cap above batch length must not warn: %s", res.Flatten())
	}
}

func TestAddIntentSingleModeIgnoresCap(t *testing.T) {
	store := testDB(t).Exploration(mustCreateExploration(t))
	tsx := NewToolSet(store, "planner")
	ctx := WithFanoutCap(t.Context(), 1)
	res, err := tsx.addIntent().Call(ctx, json.RawMessage(`{"summary":"single direction under cap"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("single add_intent under cap 1: err=%v res=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "intent created") {
		t.Fatalf("want creation, got %s", res.Flatten())
	}
}
