package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// Onda 2.1 guard: the task's canary token must never reach an LLM prompt
// (worker or planner). A model that can see the raw token can quote it from
// memory instead of from captured target evidence — exactly the false
// positive the canary layer exists to rule out. The token reaches targets
// only through the capture-proxy tamper hook.

// completionReqContains reports whether tok appears anywhere in a captured
// completion request: system segments, message texts, or tool inputs.
func completionReqContains(req llm.CompletionRequest, tok string) bool {
	for _, s := range req.System {
		if strings.Contains(s, tok) {
			return true
		}
	}
	for _, m := range req.Messages {
		for _, b := range m.Content {
			if b.Text != "" && strings.Contains(b.Text, tok) {
				return true
			}
			if len(b.Input) > 0 && strings.Contains(string(b.Input), tok) {
				return true
			}
		}
	}
	return false
}

func TestCanaryWorkerPromptDoesNotLeakToken(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	ensureTestSecrets(t, d)
	stamp := time.Now().UnixMilli()
	task, err := d.CreateTaskWithOptions(fmt.Sprintf("t-canary-noleak-w-%d", stamp), "offline canary non-leak probe; no network, no commands", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := d.EnsureTaskCanary(context.Background(), task.ID)
	if err != nil || tok == "" {
		t.Fatalf("EnsureTaskCanary = (%q, %v); the planted token is what this guard watches for", tok, err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM traffic_tamper_hooks WHERE name=$1`, db.CanaryHookName(task.ID))
		_, _ = d.Exec(`DELETE FROM task_canaries WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})

	as := d.Assets()
	dom := fmt.Sprintf("noleak-%d.cache.test", stamp)
	var assetID int64
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,task_ids) VALUES('subdomain',$1,$1,ARRAY[$2]::bigint[]) RETURNING id`, dom, task.ID).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	ts := d.Exploration(task.ExplorationID)
	intentMap := map[string]any{"summary": "probe the fixture asset", "asset_ids": []int64{assetID}}
	iid, err := ts.AddNode("intent", intentMap, 0, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(intentMap)

	prov := &captureReqProvider{}
	w := NewWorker(prov, "test-model", t.TempDir(), nil, 0, 2)
	w.SetProxy("127.0.0.1:8788", "/ca.pem")
	if _, _, err := w.Execute(t.Context(), "work#1", task.ID, as, ts, &db.Node{ID: iid, Payload: payload}, passHooks{}, nil, nil, nil); err != nil {
		t.Fatalf("Worker.Execute: %v", err)
	}
	if len(prov.reqs) == 0 {
		t.Fatal("worker made no LLM call; guard is vacuous")
	}
	for i, req := range prov.reqs {
		if completionReqContains(req, tok) {
			t.Fatalf("worker prompt %d leaked canary token %q", i, tok)
		}
	}
}

func TestCanaryPlannerPromptDoesNotLeakToken(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	ensureTestSecrets(t, d)
	stamp := time.Now().UnixMilli()
	task, err := d.CreateTaskWithOptions(fmt.Sprintf("t-canary-noleak-p-%d", stamp), "offline canary non-leak planner probe", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := d.EnsureTaskCanary(context.Background(), task.ID)
	if err != nil || tok == "" {
		t.Fatalf("EnsureTaskCanary = (%q, %v)", tok, err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM traffic_tamper_hooks WHERE name=$1`, db.CanaryHookName(task.ID))
		_, _ = d.Exec(`DELETE FROM task_canaries WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})

	s := d.Exploration(task.ExplorationID)
	goalText := "compare the two fixture observations"
	if _, err := s.AddGoal(map[string]any{"text": goalText}, "fixture"); err != nil {
		t.Fatal(err)
	}

	prov := &captureReqProvider{}
	p := NewPlanner(prov, "fixture", t.TempDir(), nil, 100000, 4)
	p.SetNonStreaming(func() bool { return true })
	// A scripted plain-text round with an empty queue is allowed to error
	// (that is correct planner behavior); the guard only cares about the
	// captured prompts.
	if _, _, err := p.Plan(t.Context(), task.ID, nil, s, goalText, nil, nil, nil); err != nil {
		t.Logf("Planner.Plan returned %v (empty round); prompts were captured", err)
	}
	if len(prov.reqs) == 0 {
		t.Fatal("planner made no LLM call; guard is vacuous")
	}
	for i, req := range prov.reqs {
		if completionReqContains(req, tok) {
			t.Fatalf("planner prompt %d leaked canary token %q", i, tok)
		}
	}
}
