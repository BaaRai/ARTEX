package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestWaiveGoalSettlesOpenGoalAndKeepsRecord verifies the store-level waiver:
// the goal flips open→abandoned (settled, like met), the payload keeps its
// text and gains the operator sign-off marker + reason, and the node still
// exists afterwards (unlike DeleteGoal, which destroys it).
func TestWaiveGoalSettlesOpenGoalAndKeepsRecord(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTaskWithOptions("waiver store test", "Keep one goal open until waived", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	gid, err := task.Store.AddGoal(map[string]any{"text": "Sweep the residual subdomain surface", "vulnclass": "information disclosure"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.WaiveGoal(gid, "work complete; evidence lives in facts 9525/9526 and finding 9528"); err != nil {
		t.Fatalf("WaiveGoal: %v", err)
	}
	node, err := task.Store.GetNode(gid)
	if err != nil || node == nil {
		t.Fatalf("goal node gone after waiver: %v %v", node, err)
	}
	if node.State != "abandoned" {
		t.Fatalf("waived goal state = %q, want %q", node.State, "abandoned")
	}
	var p map[string]any
	if err := json.Unmarshal(node.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p["text"] != "Sweep the residual subdomain surface" {
		t.Fatalf("waiver must preserve the goal text, got payload %v", p)
	}
	if p["vulnclass"] != "information disclosure" {
		t.Fatalf("waiver must preserve the goal vulnclass, got payload %v", p)
	}
	if v, _ := p["waived_by_operator"].(bool); !v {
		t.Fatalf("waiver marker missing from payload: %v", p)
	}
	if r, _ := p["waiver_reason"].(string); r != "work complete; evidence lives in facts 9525/9526 and finding 9528" {
		t.Fatalf("waiver reason not recorded: %v", p)
	}
	// Settled: HasOpenGoal must now report none, so the task can complete.
	open, err := task.Store.HasOpenGoal()
	if err != nil {
		t.Fatal(err)
	}
	if open {
		t.Fatal("an abandoned goal must count as settled (HasOpenGoal=false)")
	}
}

// TestWaiveGoalOnlyOpenGoals verifies the state guard: a met goal and a
// non-goal node cannot be waived, and waiving an already-abandoned goal fails.
func TestWaiveGoalOnlyOpenGoals(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTaskWithOptions("waiver guard test", "Guard the waiver state transitions", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	gid, err := task.Store.AddGoal(map[string]any{"text": "prove the login flow"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetNodeState(gid, "met"); err != nil {
		t.Fatal(err)
	}
	if err := task.Store.WaiveGoal(gid, "already met, cannot waive"); err == nil {
		t.Fatal("waiving a met goal must fail")
	}
	if err := task.Store.WaiveGoal(gid+9999, "no such goal"); err == nil {
		t.Fatal("waiving a nonexistent goal must fail")
	}
	// A fact node id must not be waivable as a goal.
	fid, err := task.Store.AddNode("fact", map[string]any{"summary": "plain fact"}, 0, "confirmed", "human", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.WaiveGoal(fid, "not a goal"); err == nil {
		t.Fatal("waiving a fact node must fail")
	}
	// Open → abandoned works, and a second waiver of the abandoned goal fails.
	gid2, err := task.Store.AddGoal(map[string]any{"text": "second goal"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.WaiveGoal(gid2, "settled by operator review"); err != nil {
		t.Fatalf("waiving an open goal must succeed: %v", err)
	}
	if err := task.Store.WaiveGoal(gid2, "waive again"); err == nil {
		t.Fatal("waiving an already-abandoned goal must fail")
	}
}

// TestEditGoalWaiverRequest verifies the HTTP handler contract: the waiver
// branch requires a reason, refuses to mix with a text edit, refuses unknown
// states and the agent-gated "met" state, and only accepts an open goal.
func TestEditGoalWaiverRequest(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	task, err := m.CreateTaskWithOptions("waiver handler test", "Exercise the waiver endpoint contract", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}

	gid, err := task.Store.AddGoal(map[string]any{"text": "residual surface sweep"}, "human")
	if err != nil {
		t.Fatal(err)
	}

	send := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPatch, "/api/tasks/"+task.ID+"/goals/"+i64s(gid), strings.NewReader(body))
		req.SetPathValue("id", task.ID)
		req.SetPathValue("gid", i64s(gid))
		rec := httptest.NewRecorder()
		s.editGoal(rec, req)
		return rec
	}

	// Missing reason → 400.
	if rec := send(`{"state":"abandoned"}`); rec.Code != 400 {
		t.Fatalf("waiver without reason: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// Mixing waiver with a text edit → 400.
	if rec := send(`{"state":"abandoned","reason":"ok","text":"new text"}`); rec.Code != 400 {
		t.Fatalf("waiver with text edit: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// Unknown state → 400.
	if rec := send(`{"state":"paused"}`); rec.Code != 400 {
		t.Fatalf("unknown state: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// "met" is agent-gated (prove_goal with verified evidence) → 400.
	if rec := send(`{"state":"met","reason":"trust me"}`); rec.Code != 400 {
		t.Fatalf("operator-set met: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// Valid waiver → 200, state abandoned.
	rec := send(`{"state":"abandoned","reason":"evidence lives in fact 9547"}`)
	if rec.Code != 200 {
		t.Fatalf("valid waiver: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		State string `json:"state"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.State != "abandoned" {
		t.Fatalf("waived goal state = %q, want abandoned", got.State)
	}
	// Second waiver of the now-abandoned goal → 409.
	if rec := send(`{"state":"abandoned","reason":"again"}`); rec.Code != 409 {
		t.Fatalf("double waiver: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// The waiver queued a goal_waived trigger to wake the planner.
	task.trigMu.Lock()
	pending := len(task.pendingTriggers)
	kind := ""
	if pending > 0 {
		kind = task.pendingTriggers[0].Kind
	}
	task.trigMu.Unlock()
	if pending == 0 || kind != "goal_waived" {
		t.Fatalf("expected a pending goal_waived trigger after waiver, got %d pending (first kind %q)", pending, kind)
	}
}
