package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// runPlannerLoop starts the planner loop of task and stops it when the test ends.
func (f *targetScopeFixture) runPlannerLoop(t *testing.T, task *Task) {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.e.plannerLoop(ctx, task)
	}()
	t.Cleanup(func() {
		stop()
		<-done
	})
}

// newTaskWithMetGoal creates a task whose only goal is already met, the state
// prove_goal leaves behind when it closes the last goal of a task.
func (f *targetScopeFixture) newTaskWithMetGoal(t *testing.T, opts db.TaskCreateOptions) *Task {
	t.Helper()
	created, err := f.m.CreateTaskWithOptions("coverage stop rule probe", "probe goal", opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	task, ok := f.m.Task(created.ID)
	if !ok {
		t.Fatal("task not found after creation")
	}
	goal, err := task.Store.AddGoal(map[string]any{"summary": "probe goal"}, "seed")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetNodeState(goal, "met"); err != nil {
		t.Fatal(err)
	}
	return task
}

// A coverage-mode task whose goals are all met stays open while its frontier
// has uncovered cells: the planner loop plans for them instead of settling the
// task done. Once every cell is covered or waived, the same loop settles it.
func TestCoverageModeOpenFrontierKeepsTaskOpen(t *testing.T) {
	f := newTargetScopeFixture(t)
	task := f.newTaskWithMetGoal(t, db.TaskCreateOptions{TaskMode: db.TaskModeCoverage})
	taskID := mustTaskID(t, task.ID)
	as := f.m.Assets()
	orders := db.CoverageEntry{Surface: "https://app.example.test/orders", RiskArea: "idor_bola", Outcome: db.OutcomeNeedsFollowUp}
	search := db.CoverageEntry{Surface: "https://app.example.test/search", RiskArea: "injection", Outcome: db.OutcomeNeedsFollowUp}
	for _, cell := range []db.CoverageEntry{orders, search} {
		if err := as.RecordCoverage(taskID, cell); err != nil {
			t.Fatal(err)
		}
	}

	probe := newScopeProbeProvider()
	f.usePlanner(probe)
	f.runPlannerLoop(t, task)
	task.Notify()
	waitUntil(t, "a planning round or a settled task", func() bool {
		return probe.turn.Load() > 0 || isTerminalStatus(f.m.TaskStatus(task.ID))
	})
	if st := f.m.TaskStatus(task.ID); isTerminalStatus(st) {
		t.Fatalf("task settled %q with 2 uncovered frontier cells", st)
	}
	waitUntil(t, "the planning round to finish", func() bool { return f.e.inflightCount(task.ID) == 0 })

	// One cell covered with evidence, the other waived by an operator: the
	// frontier is closed and the task settles.
	orders.Outcome, orders.Evidence, orders.Proven = db.OutcomeNoIssueFound, "fact 1", true
	if err := as.RecordCoverage(taskID, orders); err != nil {
		t.Fatal(err)
	}
	if rep, err := as.CoverageFrontierSummary(taskID, 1); err != nil || rep.OpenCount != 1 {
		t.Fatalf("after covering one cell: report=%+v err=%v, want 1 uncovered cell", rep, err)
	}
	waived, err := as.WaiveFrontierCells(taskID, []db.FrontierKey{{Surface: search.Surface, RiskArea: search.RiskArea}}, "accepted by the operator", "tester")
	if err != nil || waived != 1 {
		t.Fatalf("waive the last cell: waived=%d err=%v", waived, err)
	}
	task.Notify()
	waitUntil(t, "the covered task to settle done", func() bool { return f.m.TaskStatus(task.ID) == "done" })
}

// Goal mode keeps its behavior: a task with no open goal and no active intent
// settles done without a planning round, whatever its coverage ledger says.
func TestGoalModeNoOpenGoalStillSettlesDone(t *testing.T) {
	f := newTargetScopeFixture(t)
	task := f.newTaskWithMetGoal(t, db.TaskCreateOptions{})
	followUp := db.CoverageEntry{Surface: "https://app.example.test/orders", RiskArea: "idor_bola", Outcome: db.OutcomeNeedsFollowUp}
	if err := f.m.Assets().RecordCoverage(mustTaskID(t, task.ID), followUp); err != nil {
		t.Fatal(err)
	}

	probe := newScopeProbeProvider()
	f.usePlanner(probe)
	f.runPlannerLoop(t, task)
	task.Notify()
	waitUntil(t, "the goal-mode task to settle done", func() bool { return f.m.TaskStatus(task.ID) == "done" })
	if n := probe.turn.Load(); n != 0 {
		t.Fatalf("goal mode ran %d model calls for a task with no open goal, want 0", n)
	}
}

// A capped candidate enumeration keeps a coverage-mode task open even when
// every stored cell is resolved, so automatic completion cannot bypass the
// omission signal.
func TestCoverageModeOmittedCandidatesKeepTaskOpen(t *testing.T) {
	f := newTargetScopeFixture(t)
	task := f.newTaskWithMetGoal(t, db.TaskCreateOptions{TaskMode: db.TaskModeCoverage})
	taskID := mustTaskID(t, task.ID)
	if _, err := f.m.PG().Exec(`UPDATE tasks SET coverage_candidates_omitted=TRUE WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	probe := newScopeProbeProvider()
	f.usePlanner(probe)
	f.runPlannerLoop(t, task)
	task.Notify()
	waitUntil(t, "a planning round for omitted candidates", func() bool {
		return probe.turn.Load() > 0 || isTerminalStatus(f.m.TaskStatus(task.ID))
	})
	if st := f.m.TaskStatus(task.ID); isTerminalStatus(st) {
		t.Fatalf("task settled %q despite omitted frontier candidates", st)
	}
	waitUntil(t, "the planning round to finish", func() bool { return f.e.inflightCount(task.ID) == 0 })
}

// A device-required frontier cell stays tracked but is not part of the static
// phase stop, so it does not keep a coverage task open by itself.
func TestCoverageModeDeviceRequiredCellDoesNotKeepTaskOpen(t *testing.T) {
	f := newTargetScopeFixture(t)
	task := f.newTaskWithMetGoal(t, db.TaskCreateOptions{TaskMode: db.TaskModeCoverage})
	taskID := mustTaskID(t, task.ID)
	if _, err := f.m.PG().Exec(`INSERT INTO coverage_frontier(task_id, surface, risk_area, actor, vector, requires_device, state)
VALUES ($1, 'com.example/.MainActivity', 'authn_bypass', 'app:com.attacker', 'device_only', true, 'untested')`, taskID); err != nil {
		t.Fatal(err)
	}
	probe := newScopeProbeProvider()
	f.usePlanner(probe)
	f.runPlannerLoop(t, task)
	task.Notify()
	waitUntil(t, "the device-only frontier task to settle done", func() bool { return f.m.TaskStatus(task.ID) == "done" })
	if n := probe.turn.Load(); n != 0 {
		t.Fatalf("device-only frontier ran %d model calls, want 0", n)
	}
}

// Goal-mode tasks have no frontier cells, yet stale needs_follow_up rows in
// coverage_ledger (for example when a later intent closed the same risk_area
// under a differently worded surface string) can be waived through
// POST /api/tasks/{id}/coverage/waive with a mandatory reason and an audit
// trail in coverage_ledger_history.
func TestWaiveTaskCoverageGoalModeLedgerGaps(t *testing.T) {
	s, request := ingestServer(t)
	covOn := true
	created, err := s.m.CreateTaskWithOptions("goal waive", "reconcile stale follow-up rows", db.TaskCreateOptions{
		CoverageEnabled: &covOn,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	taskID := mustTaskID(t, created.ID)
	as := s.m.Assets()

	for _, e := range []db.CoverageEntry{
		{Surface: "/api/orders (initial check)", RiskArea: "idor_bola", Outcome: db.OutcomeNeedsFollowUp, Reason: "recheck with second account"},
		{Surface: "https://app.example.test/api/orders", RiskArea: "idor_bola", Outcome: db.OutcomeReported, Evidence: "finding 1"},
		{Surface: "/api/search?q= (pending)", RiskArea: "sqli", Outcome: db.OutcomeNeedsFollowUp, Reason: "check blind payload"},
		{Surface: "https://app.example.test/api/search", RiskArea: "sqli", Outcome: db.OutcomeNoIssueFound, Evidence: "fact 2"},
	} {
		if err := as.RecordCoverage(taskID, e); err != nil {
			t.Fatal(err)
		}
	}

	// Missing reason is rejected.
	bad := request(http.MethodPost, "/api/tasks/"+created.ID+"/coverage/waive", `{"cells":[{"surface":"/api/orders (initial check)","risk_area":"idor_bola"}],"reason":"   "}`)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("empty reason status = %d body=%s, want 400", bad.Code, bad.Body.String())
	}

	// Waiving the two stale follow-up rows plus an already-closed row closes only the two open follow-ups.
	body := `{"cells":[
		{"surface":"/api/orders (initial check)","risk_area":"idor_bola"},
		{"surface":"/api/search?q= (pending)","risk_area":"sqli"},
		{"surface":"https://app.example.test/api/orders","risk_area":"idor_bola"}
	],"reason":"superseded by later intent entries"}`
	res := request(http.MethodPost, "/api/tasks/"+created.ID+"/coverage/waive", body)
	if res.Code != http.StatusOK {
		t.Fatalf("waive status = %d body=%s, want 200", res.Code, res.Body.String())
	}
	var payload struct {
		Waived int                `json:"waived"`
		Ledger *db.CoverageLedger `json:"ledger"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v body=%s", err, res.Body.String())
	}
	if payload.Waived != 2 {
		t.Fatalf("waived = %d, want 2 (body=%s)", payload.Waived, res.Body.String())
	}
	if payload.Ledger == nil || len(payload.Ledger.Gaps) != 0 {
		t.Fatalf("ledger gaps after waive = %+v, want 0", payload.Ledger)
	}

	// GET /api/tasks/{id}/coverage reflects zero remaining gaps.
	getRes := request(http.MethodGet, "/api/tasks/"+created.ID+"/coverage", "")
	if getRes.Code != http.StatusOK {
		t.Fatalf("GET coverage status = %d body=%s", getRes.Code, getRes.Body.String())
	}
	var cov db.Coverage
	if err := json.Unmarshal(getRes.Body.Bytes(), &cov); err != nil {
		t.Fatalf("decode GET coverage: %v", err)
	}
	if cov.CoverageLedger == nil || len(cov.CoverageLedger.Gaps) != 0 {
		t.Fatalf("GET coverage gaps = %+v, want 0", cov.CoverageLedger)
	}

	// Re-waiving the same cells is idempotent and writes no extra history rows.
	var histBefore int
	if err := s.m.PG().QueryRow(`SELECT COUNT(*) FROM coverage_ledger_history WHERE task_id=$1`, taskID).Scan(&histBefore); err != nil {
		t.Fatal(err)
	}
	if histBefore != 6 {
		t.Fatalf("history count = %d, want 6 (4 initial + 2 operator waivers)", histBefore)
	}
	again := request(http.MethodPost, "/api/tasks/"+created.ID+"/coverage/waive", body)
	if again.Code != http.StatusOK {
		t.Fatalf("repeat waive status = %d body=%s", again.Code, again.Body.String())
	}
	var againPayload struct {
		Waived int `json:"waived"`
	}
	if err := json.Unmarshal(again.Body.Bytes(), &againPayload); err != nil {
		t.Fatal(err)
	}
	if againPayload.Waived != 0 {
		t.Fatalf("repeat waive count = %d, want 0", againPayload.Waived)
	}
	var histAfter int
	if err := s.m.PG().QueryRow(`SELECT COUNT(*) FROM coverage_ledger_history WHERE task_id=$1`, taskID).Scan(&histAfter); err != nil {
		t.Fatal(err)
	}
	if histAfter != histBefore {
		t.Fatalf("repeat waive appended history: before=%d after=%d", histBefore, histAfter)
	}
}

// Reproduces the goal-mode report invariant: waiving the sole needs_follow_up
// row for a mandatory goal vulnclass closes the needs_follow_up gap without
// hiding the untested risk class from GET /api/report (unrecorded_risk_class).
func TestWaiveTaskCoverageGoalModePreservesUnexaminedClassInReport(t *testing.T) {
	s, request := ingestServer(t)
	covOn := true
	created, err := s.m.CreateTaskWithOptions("goal waive untested", "check idor", db.TaskCreateOptions{
		CoverageEnabled: &covOn,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	taskID := mustTaskID(t, created.ID)
	as := s.m.Assets()

	var expID int64
	if err := s.m.PG().QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.PG().Exploration(expID).AddNode(db.KindGoal, map[string]any{
		"vulnclass": "idor_bola",
		"summary":   "test order access control",
	}, 0, "open", "fixture", nil); err != nil {
		t.Fatal(err)
	}
	if err := as.RecordCoverage(taskID, db.CoverageEntry{
		Surface:  "/api/orders",
		RiskArea: "idor_bola",
		Outcome:  db.OutcomeNeedsFollowUp,
		Reason:   "not started, no second account",
	}); err != nil {
		t.Fatal(err)
	}

	res := request(http.MethodPost, "/api/tasks/"+created.ID+"/coverage/waive", `{"cells":[{"surface":"/api/orders","risk_area":"idor_bola"}],"reason":"accepted, not tested"}`)
	if res.Code != http.StatusOK {
		t.Fatalf("waive status = %d body=%s, want 200", res.Code, res.Body.String())
	}
	if _, err := s.m.PG().Exec(`UPDATE tasks SET status='done', completed_at=now() WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}

	repRes := request(http.MethodGet, "/api/report?task="+created.ID, "")
	if repRes.Code != http.StatusOK {
		t.Fatalf("GET /api/report status = %d body=%s", repRes.Code, repRes.Body.String())
	}
	body := repRes.Body.String()
	if !strings.Contains(body, "unrecorded_risk_class idor_bola") {
		t.Fatalf("GET /api/report hid untested risk class after waiver:\n%s", body)
	}
	if strings.Contains(body, "needs_follow_up /api/orders") {
		t.Fatalf("GET /api/report still listed waived needs_follow_up:\n%s", body)
	}
	if !strings.Contains(body, "Ledger entries: 1, open gaps: 1") {
		t.Fatalf("GET /api/report gap count mismatch:\n%s", body)
	}
}
