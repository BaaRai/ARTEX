package server

import (
	"context"
	"encoding/json"
	"iter"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

type inspectBeforeStreamProvider struct {
	once      sync.Once
	onStream  func()
	replyText string
}

func (p *inspectBeforeStreamProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.once.Do(func() {
			if p.onStream != nil {
				p.onStream()
			}
		})
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 20}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: p.replyText}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 5}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *inspectBeforeStreamProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock(p.replyText)},
	}, "end_turn", llm.Usage{InputTokens: 20, OutputTokens: 5}, nil
}

func findPlannerTool(t *testing.T, ts *agent.ToolSet, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range ts.PlannerTools() {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("planner tool %q not found", name)
	return nil
}

// TestRunIntentSameOwnerRerunHidesPriorErrorBeforeModelOutput verifies that when
// a failed/blocked intent is reopened and re-claimed under the exact same worker
// name ("work#1"), get_worker_output does not surface the prior attempt's error
// result even before the new run emits its first model activity.
func TestRunIntentSameOwnerRerunHidesPriorErrorBeforeModelOutput(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})

	intentID, err := task.Store.AddIntent(
		map[string]any{"summary": "test same-owner rerun worker output"},
		1, nil, "planner",
	)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate a prior attempt by work#1 that ended with an ordinary execution error
	// and settled as blocked.
	if _, err := task.Store.ClaimIntentToken(intentID, "work#1"); err != nil {
		t.Fatal(err)
	}
	priorResID, err := task.Store.AppendActivity(db.Activity{
		NodeID:  &intentID,
		Worker:  "work#1",
		Kind:    "result",
		IsError: true,
		Summary: "execution error: upstream 503",
		Detail:  "execution error: upstream 503",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentState(intentID, "blocked"); err != nil {
		t.Fatal(err)
	}

	// Reopen and re-claim under the exact same worker name ("work#1").
	reopened, err := task.Store.ReopenIntent(intentID)
	if err != nil || !reopened {
		t.Fatalf("ReopenIntent(%d) = (%v, %v), want (true, nil)", intentID, reopened, err)
	}
	intent, token, claimedAt := g.s.engine.claimNext(task, "work#1")
	if intent == nil || intent.ID != intentID {
		t.Fatalf("claimNext returned %+v, want intent %d", intent, intentID)
	}

	plannerTS := agent.NewToolSet(task.Store, "planner")
	getOutputTool := findPlannerTool(t, plannerTS, "get_worker_output")

	var midRunRaw string
	var midRunErr error
	prov := &inspectBeforeStreamProvider{
		replyText: "fresh attempt completed",
		onStream: func() {
			in, _ := json.Marshal(map[string]any{"intent_id": intentID})
			res, callErr := getOutputTool.Call(context.Background(), in, nil)
			midRunErr = callErr
			if callErr == nil {
				midRunRaw = res.Flatten()
			}
		},
	}

	worker := agent.NewWorker(prov, "test-model", g.m.dir, nil, 0, 8)
	g.s.engine.runIntent(
		context.Background(), task, "work#1",
		worker, intent, token, claimedAt, "", "",
	)

	if midRunErr != nil {
		t.Fatalf("get_worker_output call error: %v", midRunErr)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(midRunRaw), &out); err != nil {
		t.Fatalf("get_worker_output invalid json: %v (%s)", err, midRunRaw)
	}
	if out["state"] != "running" || out["running"] != true || out["is_error"] != false {
		t.Fatalf("mid-run get_worker_output = %#v, want running non-error status", out)
	}
	if s, _ := out["final_text"].(string); s == "execution error: upstream 503" {
		t.Fatalf("mid-run get_worker_output leaked prior attempt error: %#v", out)
	}

	// Verify the round boundary was written after the prior result.
	newer, _, err := task.Store.ActivityList(&intentID, priorResID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(newer) == 0 || newer[0].Kind != "round" {
		t.Fatalf("first activity after prior result = %+v, want kind=round", newer)
	}
}
