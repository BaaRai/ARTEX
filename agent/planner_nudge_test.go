package agent

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// TestPlannerNudgesOnTextOnlyEndTurn verifies that when the planner model ends
// its turn with plain-text JSON instead of calling add_intent (leaving 0 active
// intents with unmet goals), Planner.Plan nudges once on the same session.
func TestPlannerNudgesOnTextOnlyEndTurn(t *testing.T) {
	f := newHookReachFixture(t)
	var turns atomic.Int64
	prov := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		var events []llm.StreamEvent
		switch turns.Add(1) {
		case 1:
			// Simulate model emitting Markdown JSON instead of calling add_intent.
			events = []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "**New exploration intents**\n```json\n[{\"summary\":\"probe /api/v1\"}]\n```"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			}
		case 2:
			raw, _ := json.Marshal(map[string]any{
				"intents": []map[string]any{{"summary": "probe /api/v1/auth after nudge"}},
			})
			events = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "call-add-intent-1", ToolName: "add_intent"},
				{Type: llm.SEToolInputJSON, Text: string(raw)},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		default:
			events = []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "dispatched"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			}
		}
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}}

	planner := NewPlanner(prov, "test-model", f.workDir, nil, 0, 3)
	met, _, err := planner.Plan(f.ctx, f.expID, nil, f.ts, "probe goal", nil, nil, nil)
	if err != nil {
		t.Fatalf("Planner.Plan error: %v", err)
	}
	if met {
		t.Fatalf("expected GoalMet=false, got true")
	}
	if got := turns.Load(); got < 2 {
		t.Fatalf("expected at least 2 LLM turns (initial + nudge), got %d", got)
	}
	active, err := f.ts.HasActiveIntent()
	if err != nil {
		t.Fatalf("HasActiveIntent: %v", err)
	}
	if !active {
		t.Fatalf("expected active intent after planner nudge, got none")
	}
}
